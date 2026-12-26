import type { AuditEntry } from "../../../shared/types.ts";
import type { Db } from "../db/index.ts";

const SECRET = /private|psk|presharedkey|password|secret|api.?key|token|code/i;

/** Second line of defence: callers already pass only safe fields. */
export function redact(v: unknown): unknown {
  if (Array.isArray(v)) return v.map(redact);
  if (v && typeof v === "object") {
    return Object.fromEntries(Object.entries(v).map(([k, x]) => [k, SECRET.test(k) && typeof x !== "boolean" ? "[redacted]" : redact(x)]));
  }
  return v;
}

export interface Actor { userId: number | null; username: string; ip: string }
export interface AuditInput {
  workspace?: { id: number; name: string } | null; action: string; target: string;
  detail?: Record<string, unknown> | null; result?: "ok" | "failed"; error?: string | null;
}

export class Audit {
  constructor(private readonly db: Db) {}

  write(actor: Actor, e: AuditInput) {
    this.db.prepare(`INSERT INTO audit (at, workspace_id, workspace_name, user_id, username, ip, action, target, detail, result, error)
      VALUES (?,?,?,?,?,?,?,?,?,?,?)`).run(Date.now(), e.workspace?.id ?? null, e.workspace?.name ?? null, actor.userId, actor.username, actor.ip,
      e.action, e.target, e.detail ? JSON.stringify(redact(e.detail)) : null, e.result ?? "ok", e.error ?? null);
  }

  /** Runs `fn` and records the outcome either way. `detail` may be filled in while it runs. */
  async around<T>(actor: Actor, e: AuditInput & { detail: Record<string, unknown> }, fn: () => Promise<T>): Promise<T> {
    let out: T;
    try { out = await fn(); } catch (err: any) {
      this.write(actor, { ...e, result: "failed", error: String(err?.message ?? err).slice(0, 500) });
      throw err;
    }
    this.write(actor, e);
    return out;
  }

  /** `workspaceId` "none" gives entries that belong to no workspace, such as sign-ins. */
  query(f: { workspaceId?: number | "none"; q?: string; action?: string; result?: string; since?: number; before?: number; limit: number }): AuditEntry[] {
    const where: string[] = [], args: unknown[] = [];
    if (f.workspaceId === "none") where.push("workspace_id IS NULL");
    else if (f.workspaceId !== undefined) { where.push("workspace_id = ?"); args.push(f.workspaceId); }
    if (f.since) { where.push("at >= ?"); args.push(f.since); }
    if (f.before) { where.push("id < ?"); args.push(f.before); }
    if (f.action) { where.push("action LIKE ? || '%'"); args.push(f.action); }
    if (f.result) { where.push("result = ?"); args.push(f.result); }
    if (f.q) { where.push("(instr(lower(username), lower(?)) OR instr(lower(target), lower(?)) OR instr(ip, ?))"); args.push(f.q, f.q, f.q); }
    const rows = this.db.prepare(`SELECT * FROM audit ${where.length ? `WHERE ${where.join(" AND ")}` : ""} ORDER BY id DESC LIMIT ?`).all(...args, f.limit) as any[];
    return rows.map((r) => ({
      id: r.id, at: r.at, workspaceId: r.workspace_id, workspaceName: r.workspace_name, username: r.username, ip: r.ip,
      action: r.action, target: r.target, detail: r.detail ? JSON.parse(r.detail) : null, result: r.result, error: r.error,
    }));
  }

  /** Workspaces that are gone but still have entries, under the last name they had. */
  removedWorkspaces(): { id: number; name: string }[] {
    return this.db.prepare(`SELECT workspace_id AS id, workspace_name AS name FROM audit
      WHERE id IN (SELECT MAX(id) FROM audit WHERE workspace_id IS NOT NULL GROUP BY workspace_id) AND workspace_id NOT IN (SELECT id FROM workspaces) ORDER BY name`).all() as { id: number; name: string }[];
  }
}

export function toCsv(rows: AuditEntry[]): string {
  // A leading = + - @ would run as a formula when opened in a spreadsheet.
  const cell = (v: unknown) => {
    let s = v == null ? "" : String(v);
    if (/^[=+\-@\t\r]/.test(s)) s = `'${s}`;
    return /[",\r\n]/.test(s) ? `"${s.replaceAll('"', '""')}"` : s;
  };
  const head = ["time", "workspace", "user", "ip", "action", "target", "result", "error", "detail"];
  return [head, ...rows.map((r) => [new Date(r.at).toISOString(), r.workspaceName, r.username, r.ip, r.action, r.target, r.result, r.error, r.detail && JSON.stringify(r.detail)])]
    .map((r) => r.map(cell).join(",")).join("\r\n") + "\r\n";
}
