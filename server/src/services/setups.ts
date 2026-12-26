import { createHash, randomBytes } from "node:crypto";
import type { ConnectionCheck, SetupView } from "../../../shared/types.ts";
import { AppError } from "../errors.ts";
import { setupScript, undoScript } from "./setup-script.ts";
import type { WorkspaceRow, Workspaces } from "./workspaces.ts";

interface SetupRow { id: string; name: string; colour: string; url: string; endpoint_host: string; api_key: string; created_at: number }
const KEEP = 7 * 86_400_000;
const hash = (key: string) => createHash("sha256").update(key).digest("hex");
// These pass by themselves while pfSense restarts its web interface.
const RESTARTING = new Set(["fw_unreachable", "fw_tls", "fw_package_missing"]);

/** Connecting a firewall with a script instead of by hand. The key is made here and only its hash leaves the portal. */
export class Setups {
  retryMs = 3000;
  constructor(private readonly ws: Workspaces) {}

  start(p: { name: string; colour: string; url: string; endpointHost: string }): SetupView {
    if (this.ws.rows().some((r) => r.name.toLowerCase() === p.name.toLowerCase())) throw new AppError("conflict", "Another workspace already has that name.");
    const id = randomBytes(8).toString("hex"), key = randomBytes(32).toString("hex"), script = this.script(id, p.url, key);
    this.ws.db.prepare("DELETE FROM setups WHERE created_at < ?").run(Date.now() - KEEP);
    this.ws.db.prepare("INSERT INTO setups (id, name, colour, url, endpoint_host, api_key, created_at) VALUES (?,?,?,?,?,?,?)")
      .run(id, p.name, p.colour, p.url, p.endpointHost, this.ws.vault.seal(key, `setup:${id}`), Date.now());
    return { id, name: p.name, url: p.url, script };
  }
  get(id: string): SetupView {
    const r = this.row(id);
    return { id, name: r.name, url: r.url, script: this.script(id, r.url, this.key(r)) };
  }
  /** Creates the workspace once pfSense answers and every check passes; otherwise returns the checks. */
  async finish(id: string, text: string): Promise<{ workspace: { id: number; name: string; url: string } | null; checks: ConnectionCheck[] }> {
    const r = this.row(id), apiKey = this.key(r), ca = readCode(text, id), checks = await this.check(r.url, apiKey, ca);
    if (!checks.every((c) => c.ok)) return { workspace: null, checks };
    const created = this.ws.db.transaction(() => {
      if (!this.ws.db.prepare("DELETE FROM setups WHERE id = ?").run(id).changes) throw new AppError("conflict", "This firewall has just been added.");
      return this.ws.create({ name: r.name, colour: r.colour, url: r.url, apiKey, ca, endpointHost: r.endpoint_host });
    })();
    return { workspace: { id: created, name: r.name, url: r.url }, checks };
  }

  /** The same script for a firewall that is already connected; it puts the stored key back. */
  repairScript(row: WorkspaceRow) { return this.script(`repair-${row.id}`, row.url, this.ws.apiKey(row)); }
  undoScript(row: WorkspaceRow) { return this.script(`undo-${row.id}`, row.url, this.ws.apiKey(row), undoScript); }
  async repair(row: WorkspaceRow, text: string) {
    const ca = readCode(text, `repair-${row.id}`), checks = await this.check(row.url, this.ws.apiKey(row), ca), ok = checks.every((c) => c.ok);
    if (ok) this.ws.updateConnection(row.id, { ca });
    return { ok, checks };
  }

  private row(id: string) {
    const r = this.ws.db.prepare("SELECT * FROM setups WHERE id = ? AND created_at >= ?").get(id, Date.now() - KEEP) as SetupRow | undefined;
    if (!r) throw new AppError("not_found", "This setup no longer exists. Start again with Add a firewall.");
    return r;
  }
  private key = (r: SetupRow) => this.ws.vault.open(r.api_key, `setup:${r.id}`);
  private script(id: string, url: string, key: string, make = setupScript) {
    const host = new URL(url).hostname.replace(/^\[|\]$/g, "");
    if (!/^[A-Za-z0-9.:-]+$/.test(host)) throw new AppError("bad_request", "The setup script needs an address with only letters, numbers, dots and hyphens.");
    return make({ id, host, keyHash: hash(key) });
  }
  private async check(url: string, key: string, ca: string | null) {
    const be = this.ws.connect(url, key, ca);
    try {
      for (let tries = 0; ; tries++) {
        const checks = await be.check();
        if (tries === 5 || !RESTARTING.has(checks[0]?.kind ?? "")) return checks;
        await new Promise((r) => setTimeout(r, this.retryMs));
      }
    } finally { void be.close().catch(() => {}); }
  }
}

/** Finds the code in whatever was pasted, so copying the whole pfSense page works too. */
function readCode(text: string, id: string): string | null {
  const m = [...text.matchAll(/WGP1\.([\w\s-]+)\.END/g)].at(-1);
  if (!m) throw new AppError("bad_request", "There is no complete connection code in that text. It starts with WGP1 and ends with END.");
  let c: { id?: unknown; ca?: unknown };
  try { c = JSON.parse(Buffer.from(m[1]!.replace(/\s/g, ""), "base64url").toString()); } catch { throw new AppError("bad_request", "The connection code is damaged. Copy it again."); }
  if (c.id !== id) throw new AppError("bad_request", "That code is from a different setup script. Run the script shown here and paste its code.");
  if (c.ca !== null && !(typeof c.ca === "string" && c.ca.length < 100_000 && c.ca.includes("-----BEGIN CERTIFICATE-----"))) throw new AppError("bad_request", "The connection code is damaged. Copy it again.");
  return c.ca as string | null;
}
