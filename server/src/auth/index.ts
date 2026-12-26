import { hash, verify } from "@node-rs/argon2";
import { createHash, randomBytes, timingSafeEqual } from "node:crypto";
import { AppError } from "../errors.ts";
import type { Vault } from "../crypto/vault.ts";
import { newTotpSecret, verifyTotp } from "../crypto/totp.ts";
import type { Db } from "../db/index.ts";

export interface User { id: number; username: string; is_owner: number; disabled: number; totp_enabled: number }
export interface Session { user: User; csrf: string; idHash: string }

const IDLE_MS = 2 * 3600_000, MAX_MS = 12 * 3600_000;
const MAX_FAILS = 5, LOCK_MS = 15 * 60_000;
const sha = (s: string) => createHash("sha256").update(s).digest("hex");

export class Auth {
  private readonly fails = new Map<string, { n: number; until: number }>();
  private dummyHash: Promise<string> = hash("no such user");
  setupToken: string | null = null;

  constructor(private readonly db: Db, private readonly vault: Vault) {
    if (this.needsSetup()) this.setupToken = randomBytes(18).toString("base64url");
  }

  needsSetup() { return !this.db.prepare("SELECT 1 FROM users LIMIT 1").get(); }

  async setup(token: string, username: string, password: string): Promise<User> {
    const want = Buffer.from(sha(this.setupToken ?? "")), got = Buffer.from(sha(token));
    if (!this.setupToken || !this.needsSetup() || !timingSafeEqual(want, got)) {
      throw new AppError("forbidden", "That setup token is not valid. Copy it from the portal's log.");
    }
    const pw = await hash(password);
    if (!this.needsSetup()) throw new AppError("conflict", "The portal is already set up.");
    const id = this.insertUser(username, pw, true);
    this.setupToken = null;
    return this.user(id)!;
  }

  user(id: number) { return this.db.prepare("SELECT * FROM users WHERE id = ?").get(id) as User | undefined; }

  private insertUser(username: string, pw: string, owner: boolean): number {
    try {
      return Number(this.db.prepare("INSERT INTO users (username, password_hash, is_owner, created_at) VALUES (?,?,?,?)").run(username, pw, owner ? 1 : 0, Date.now()).lastInsertRowid);
    } catch (e: any) {
      if (String(e.code).startsWith("SQLITE_CONSTRAINT")) throw new AppError("conflict", `The username "${username}" is already taken.`);
      throw e;
    }
  }
  async createUser(username: string, password: string, owner: boolean) { return this.insertUser(username, await hash(password), owner); }

  async setPassword(userId: number, password: string, keepSession?: string) {
    this.db.prepare("UPDATE users SET password_hash = ? WHERE id = ?").run(await hash(password), userId);
    this.dropSessions(userId, keepSession);
  }
  async checkPassword(userId: number, password: string) {
    const h = this.db.prepare("SELECT password_hash FROM users WHERE id = ?").pluck().get(userId) as string;
    return verify(h, password);
  }
  dropSessions(userId: number, keep = "") { this.db.prepare("DELETE FROM sessions WHERE user_id = ? AND id_hash <> ?").run(userId, keep); }

  /** Counts failures per username and address, so an outsider cannot lock an administrator out. */
  private guard(key: string) {
    const f = this.fails.get(key);
    if (f && f.n >= MAX_FAILS && f.until > Date.now()) {
      throw new AppError("forbidden", `Too many failed attempts. Try again in ${Math.ceil((f.until - Date.now()) / 60_000)} minutes.`);
    }
  }
  private fail(key: string) {
    const now = Date.now();
    if (this.fails.size > 5000) for (const [k, v] of this.fails) if (v.until < now) this.fails.delete(k);
    const f = this.fails.get(key);
    this.fails.set(key, { n: f && f.until > now ? f.n + 1 : 1, until: now + LOCK_MS });
  }

  async login(username: string, password: string, code: string | undefined, ip: string): Promise<{ user: User } | { needCode: true }> {
    const key = `${username.toLowerCase()}|${ip}`;
    this.guard(key);
    const row = this.db.prepare("SELECT * FROM users WHERE username = ?").get(username) as (User & { password_hash: string }) | undefined;
    const ok = await verify(row?.password_hash ?? await this.dummyHash, password);
    if (!row || !ok || row.disabled) { this.fail(key); throw new AppError("unauthenticated", "The username or password is not correct."); }
    if (row.totp_enabled) {
      if (!code) return { needCode: true };
      if (!this.checkSecondFactor(row.id, code)) { this.fail(key); throw new AppError("unauthenticated", "That code is not correct. Use the newest code from your app, or a recovery code."); }
    }
    this.fails.delete(key);
    return { user: row };
  }

  checkSecondFactor(userId: number, code: string): boolean {
    const r = this.db.prepare("SELECT totp_secret, totp_last_step FROM users WHERE id = ?").get(userId) as { totp_secret: string; totp_last_step: number };
    const c = code.replace(/[\s-]/g, "").toLowerCase();
    const step = verifyTotp(this.vault.open(r.totp_secret, `totp:${userId}`), c, r.totp_last_step);
    if (step !== null) {
      return this.db.prepare("UPDATE users SET totp_last_step = ? WHERE id = ? AND totp_last_step < ?").run(step, userId, step).changes === 1;
    }
    return this.db.prepare("DELETE FROM recovery_codes WHERE user_id = ? AND hash = ?").run(userId, sha(c)).changes === 1;
  }

  startTotp(user: User) {
    if (user.totp_enabled) throw new AppError("conflict", "Two-factor sign-in is already on.");
    const secret = newTotpSecret();
    this.db.prepare("UPDATE users SET totp_secret = ? WHERE id = ?").run(this.vault.seal(secret, `totp:${user.id}`), user.id);
    const label = encodeURIComponent(`WireGuard portal:${user.username}`);
    return { secret, uri: `otpauth://totp/${label}?secret=${secret}&issuer=${encodeURIComponent("WireGuard portal")}` };
  }
  confirmTotp(user: User, code: string): string[] {
    const sealed = this.db.prepare("SELECT totp_secret FROM users WHERE id = ? AND totp_enabled = 0").pluck().get(user.id) as string | null;
    const step = sealed ? verifyTotp(this.vault.open(sealed, `totp:${user.id}`), code.trim()) : null;
    if (step === null) throw new AppError("bad_request", "That code does not match. Check that your phone's clock is correct and try the newest code.");
    const codes = Array.from({ length: 10 }, () => randomBytes(5).toString("hex"));
    this.db.transaction(() => {
      this.db.prepare("UPDATE users SET totp_enabled = 1, totp_last_step = ? WHERE id = ?").run(step, user.id);
      this.db.prepare("DELETE FROM recovery_codes WHERE user_id = ?").run(user.id);
      const ins = this.db.prepare("INSERT INTO recovery_codes VALUES (?,?)");
      for (const c of codes) ins.run(user.id, sha(c));
    })();
    return codes.map((c) => `${c.slice(0, 5)}-${c.slice(5)}`);
  }
  disableTotp(userId: number) {
    this.db.transaction(() => {
      this.db.prepare("UPDATE users SET totp_enabled = 0, totp_secret = NULL, totp_last_step = 0 WHERE id = ?").run(userId);
      this.db.prepare("DELETE FROM recovery_codes WHERE user_id = ?").run(userId);
    })();
  }

  openSession(userId: number): string {
    const now = Date.now(), id = randomBytes(32).toString("base64url");
    this.db.prepare("DELETE FROM sessions WHERE created_at < ? OR last_seen < ?").run(now - MAX_MS, now - IDLE_MS);
    this.db.prepare("INSERT INTO sessions VALUES (?,?,?,?,?)").run(sha(id), userId, randomBytes(24).toString("base64url"), now, now);
    return id;
  }
  session(id: string | undefined): Session | null {
    if (!id) return null;
    const idHash = sha(id), now = Date.now();
    const s = this.db.prepare("SELECT * FROM sessions WHERE id_hash = ?").get(idHash) as { user_id: number; csrf: string; created_at: number; last_seen: number } | undefined;
    if (!s) return null;
    const user = this.user(s.user_id);
    if (!user || user.disabled || now - s.created_at > MAX_MS || now - s.last_seen > IDLE_MS) { this.closeSession(idHash); return null; }
    if (now - s.last_seen > 60_000) this.db.prepare("UPDATE sessions SET last_seen = ? WHERE id_hash = ?").run(now, idHash);
    return { user, csrf: s.csrf, idHash };
  }
  closeSession(idHash: string) { this.db.prepare("DELETE FROM sessions WHERE id_hash = ?").run(idHash); }
}
