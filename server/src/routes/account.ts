import type { FastifyInstance, FastifyReply } from "fastify";
import QRCode from "qrcode";
import * as S from "../../../shared/schemas.ts";
import type { SessionInfo, UserView } from "../../../shared/types.ts";
import { COOKIE, type Ctx } from "../app.ts";
import { AppError } from "../errors.ts";

export function accountRoutes(app: FastifyInstance, { auth, audit, db, parse, actor, cookieSecure }: Ctx) {
  const slow = { rateLimit: { max: 15, timeWindow: "1 minute" } };
  const cookie = { path: "/", httpOnly: true, sameSite: "strict" as const, secure: cookieSecure };
  const start = (reply: FastifyReply, userId: number) => reply.setCookie(COOKIE, auth.openSession(userId), cookie);

  app.get("/api/session", { config: { access: "public" } }, async (req): Promise<SessionInfo> => {
    const s = req.session;
    return {
      user: s && { id: s.user.id, username: s.user.username, isOwner: !!s.user.is_owner, totpEnabled: !!s.user.totp_enabled },
      csrf: s?.csrf ?? null, needsSetup: auth.needsSetup(),
    };
  });
  app.post("/api/setup", { config: { access: "public", ...slow } }, async (req, reply) => {
    const b = parse(S.setup, req.body);
    const u = await auth.setup(b.token, b.username, b.password);
    audit.write({ userId: u.id, username: u.username, ip: req.ip }, { action: "portal.setup", target: u.username });
    start(reply, u.id);
    return { ok: true };
  });
  app.post("/api/login", { config: { access: "public", ...slow } }, async (req, reply) => {
    const b = parse(S.login, req.body);
    try {
      const r = await auth.login(b.username, b.password, b.code, req.ip);
      if ("needCode" in r) return r;
      audit.write({ userId: r.user.id, username: r.user.username, ip: req.ip }, { action: "account.sign_in", target: r.user.username });
      start(reply, r.user.id);
      return { ok: true };
    } catch (e: any) {
      audit.write({ userId: null, username: b.username.replace(/\p{Cc}/gu, "").slice(0, 60) || "-", ip: req.ip }, { action: "account.sign_in", target: "-", result: "failed", error: e.message });
      throw e;
    }
  });
  app.post("/api/logout", { config: { access: "user" } }, async (req, reply) => {
    auth.closeSession(req.session!.idHash);
    reply.clearCookie(COOKIE, cookie);
    return { ok: true };
  });

  const confirmPassword = async (userId: number, pw: string) => {
    if (!await auth.checkPassword(userId, pw)) throw new AppError("bad_request", "Your current password is not correct.");
  };
  app.post("/api/me/password", { config: { access: "user", ...slow } }, async (req) => {
    const b = parse(S.changePassword, req.body), s = req.session!;
    await confirmPassword(s.user.id, b.current);
    await auth.setPassword(s.user.id, b.password, s.idHash);
    audit.write(actor(req), { action: "account.password_change", target: s.user.username });
    return { ok: true };
  });
  app.post("/api/me/totp/start", { config: { access: "user", ...slow } }, async (req) => {
    const t = auth.startTotp(req.session!.user);
    return { secret: t.secret, qr: await QRCode.toString(t.uri, { type: "svg", margin: 3 }) };
  });
  app.post("/api/me/totp/confirm", { config: { access: "user", ...slow } }, async (req) => {
    const recoveryCodes = auth.confirmTotp(req.session!.user, parse(S.totpCode, req.body).code);
    audit.write(actor(req), { action: "account.two_factor_on", target: req.session!.user.username });
    return { recoveryCodes };
  });
  app.post("/api/me/totp/disable", { config: { access: "user", ...slow } }, async (req) => {
    await confirmPassword(req.session!.user.id, parse(S.passwordOnly, req.body).password);
    auth.disableTotp(req.session!.user.id);
    audit.write(actor(req), { action: "account.two_factor_off", target: req.session!.user.username });
    return { ok: true };
  });

  // ---- users (portal owners) ----
  const owner = { config: { access: "owner" as const } };
  app.get("/api/users", owner, async (): Promise<UserView[]> => {
    const m = db.prepare("SELECT * FROM memberships").all() as any[];
    return (db.prepare("SELECT * FROM users ORDER BY username").all() as any[]).map((u) => ({
      id: u.id, username: u.username, isOwner: !!u.is_owner, disabled: !!u.disabled, totpEnabled: !!u.totp_enabled,
      memberships: m.filter((x) => x.user_id === u.id).map((x) => ({ workspaceId: x.workspace_id, role: x.role })),
    }));
  });
  const setMemberships = (userId: number, list: { workspaceId: number; role: string }[]) => {
    db.prepare("DELETE FROM memberships WHERE user_id = ?").run(userId);
    const ins = db.prepare("INSERT OR REPLACE INTO memberships SELECT id, ?, ? FROM workspaces WHERE id = ?");
    for (const m of list) ins.run(userId, m.role, m.workspaceId);
  };
  app.post("/api/users", owner, async (req) => {
    const b = parse(S.newUser, req.body);
    const id = await auth.createUser(b.username, b.password, b.isOwner);
    db.transaction(() => setMemberships(id, b.memberships))();
    audit.write(actor(req), { action: "user.create", target: b.username, detail: { owner: b.isOwner, memberships: b.memberships } });
    return { id };
  });
  const target = (id: string) => { const u = auth.user(Number(id)); if (!u) throw new AppError("not_found", "That user does not exist."); return u; };
  const keepAnOwner = (id: number) => {
    if (!db.prepare("SELECT 1 FROM users WHERE is_owner = 1 AND disabled = 0 AND id <> ?").get(id)) throw new AppError("conflict", "The portal needs at least one active owner. Make someone else an owner first.");
  };
  app.patch("/api/users/:id", owner, async (req) => {
    const b = parse(S.editUser, req.body), u = target((req.params as any).id);
    if (u.is_owner && !u.disabled && (b.isOwner === false || b.disabled)) keepAnOwner(u.id);
    db.transaction(() => {
      if (b.isOwner !== undefined) db.prepare("UPDATE users SET is_owner = ? WHERE id = ?").run(b.isOwner ? 1 : 0, u.id);
      if (b.disabled !== undefined) db.prepare("UPDATE users SET disabled = ? WHERE id = ?").run(b.disabled ? 1 : 0, u.id);
      if (b.memberships) setMemberships(u.id, b.memberships);
      if (b.disabled) auth.dropSessions(u.id);
    })();
    if (b.resetTotp) auth.disableTotp(u.id);
    if (b.password) await auth.setPassword(u.id, b.password, u.id === req.session!.user.id ? req.session!.idHash : "");
    const { password, resetTotp, ...detail } = b;
    audit.write(actor(req), { action: "user.update", target: u.username, detail: { ...detail, newPasswordSet: !!password, twoFactorReset: !!resetTotp } });
    return { ok: true };
  });
  app.delete("/api/users/:id", owner, async (req) => {
    const u = target((req.params as any).id);
    if (u.id === req.session!.user.id) throw new AppError("conflict", "You cannot remove your own account.");
    if (u.is_owner) keepAnOwner(u.id);
    db.prepare("DELETE FROM users WHERE id = ?").run(u.id);
    audit.write(actor(req), { action: "user.remove", target: u.username });
    return { ok: true };
  });
}
