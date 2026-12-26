import { AppError } from "../errors.ts";
import type { FirewallBackend, FwConfig, FwTunnelStatus } from "../backend/types.ts";
import { PfrestBackend } from "../backend/pfrest.ts";
import type { Vault } from "../crypto/vault.ts";
import type { Db } from "../db/index.ts";
import type { WorkspaceColour } from "../../../shared/types.ts";

export interface WorkspaceRow {
  id: number; name: string; colour: WorkspaceColour; url: string; api_key: string; ca: string | null;
  endpoint_host: string; dns: string; client_routes: string; keepalive: number;
}
export interface PeerRow { public_key: string; private_key: string | null; psk: string | null; dns: string | null; client_routes: string | null; mtu: number | null }
export interface TunnelRow { tunnel: string; endpoint_host: string; endpoint_port: number | null; dns: string | null; client_routes: string | null }

const CONFIG_TTL = 15_000, STATUS_TTL = 5_000;

/** One firewall connection with its own lock and cache, so firewalls cannot affect each other. */
export class Workspace {
  private tail: Promise<unknown> = Promise.resolve();
  private cfg: { at: number; value: FwConfig } | null = null;
  private stat: { at: number; value: FwTunnelStatus[] } | null = null;
  private loading: Promise<void> | null = null;
  private generation = 0;
  problem: AppError | null = null;
  private failedAt = 0;

  constructor(public row: WorkspaceRow, readonly backend: FirewallBackend) {}

  /** Serves the last known state when the firewall is unreachable; `problem` says why it is old. */
  async snapshot(): Promise<{ config: FwConfig; status: FwTunnelStatus[]; at: number; stale: boolean }> {
    const now = Date.now();
    const old = !this.cfg || now - this.cfg.at > CONFIG_TTL || !this.stat || now - this.stat.at > STATUS_TTL;
    if (old && !(this.problem && now - this.failedAt < 4000)) await (this.loading ??= this.refresh().finally(() => { this.loading = null; }));
    if (!this.cfg || !this.stat) throw this.problem ?? new AppError("fw_error", "The firewall state is not available yet.");
    return { config: this.cfg.value, status: this.stat.value, at: Math.min(this.stat.at, this.problem ? this.cfg.at : Infinity), stale: !!this.problem };
  }

  private async refresh() {
    const gen = this.generation;
    try {
      const needCfg = !this.cfg || Date.now() - this.cfg.at > CONFIG_TTL;
      const [cfg, stat] = await Promise.all([needCfg ? this.backend.readConfig() : null, this.backend.readStatus()]);
      if (gen !== this.generation) return; // a write finished meanwhile; its result is newer
      const at = Date.now();
      if (cfg) this.cfg = { at, value: cfg };
      this.stat = { at, value: stat };
      this.problem = null;
    } catch (e) {
      this.problem = e instanceof AppError ? e : new AppError("fw_error", "Reading the firewall failed unexpectedly.");
      this.failedAt = Date.now();
    }
  }

  /** Runs one change at a time against freshly read configuration, then refreshes the cache. */
  write<T>(fn: (be: FirewallBackend, config: FwConfig) => Promise<T>): Promise<T> {
    const run = this.tail.then(async () => {
      try { return await fn(this.backend, await this.backend.readConfig()); }
      finally {
        try {
          const [cfg, stat] = await Promise.all([this.backend.readConfig(), this.backend.readStatus()]);
          this.generation++;
          this.cfg = { at: Date.now(), value: cfg };
          this.stat = { at: Date.now(), value: stat };
          this.problem = null;
        } catch { this.generation++; if (this.cfg) this.cfg.at = 0; }
      }
    });
    this.tail = run.catch(() => {});
    return run;
  }
  get lastConfig() { return this.cfg?.value ?? null; }
}

export class Workspaces {
  private readonly live = new Map<number, Workspace>();
  constructor(readonly db: Db, readonly vault: Vault) {}

  connect(url: string, apiKey: string, ca: string | null): FirewallBackend { return new PfrestBackend({ url, apiKey, ca }); }

  row(id: number) { return this.db.prepare("SELECT * FROM workspaces WHERE id = ?").get(id) as WorkspaceRow | undefined; }
  rows() { return this.db.prepare("SELECT * FROM workspaces ORDER BY name").all() as WorkspaceRow[]; }

  get(id: number): Workspace {
    const row = this.row(id);
    if (!row) throw new AppError("not_found", "That workspace does not exist.");
    let ws = this.live.get(id);
    if (!ws) this.live.set(id, ws = new Workspace(row, this.connect(row.url, this.apiKey(row), row.ca)));
    ws.row = row;
    return ws;
  }
  apiKey(row: WorkspaceRow) { return this.vault.open(row.api_key, `ws:${row.id}:api_key`); }

  create(w: { name: string; colour: string; url: string; apiKey: string; ca: string | null; endpointHost: string }): number {
    return this.unique(() => this.db.transaction(() => {
      const id = Number(this.db.prepare("INSERT INTO workspaces (name, colour, url, api_key, ca, endpoint_host, created_at) VALUES (?,?,?,'',?,?,?)")
        .run(w.name, w.colour, w.url, w.ca, w.endpointHost, Date.now()).lastInsertRowid);
      this.db.prepare("UPDATE workspaces SET api_key = ? WHERE id = ?").run(this.vault.seal(w.apiKey, `ws:${id}:api_key`), id);
      return id;
    })());
  }
  updateConnection(id: number, p: { name?: string; colour?: string; url?: string; apiKey?: string; ca?: string | null }) {
    this.unique(() => this.set("workspaces", id, {
      name: p.name, colour: p.colour, url: p.url, ca: p.ca, api_key: p.apiKey === undefined ? undefined : this.vault.seal(p.apiKey, `ws:${id}:api_key`),
    }));
    if (p.url !== undefined || p.apiKey !== undefined || p.ca !== undefined) this.disconnect(id);
  }
  updateDefaults(id: number, p: { endpointHost?: string; dns?: string[]; clientRoutes?: string[]; keepalive?: number }) {
    this.set("workspaces", id, { endpoint_host: p.endpointHost, dns: json(p.dns), client_routes: json(p.clientRoutes), keepalive: p.keepalive });
  }
  private set(table: string, id: number, cols: Record<string, unknown>) {
    const e = Object.entries(cols).filter(([, v]) => v !== undefined);
    if (e.length) this.db.prepare(`UPDATE ${table} SET ${e.map(([k]) => `${k} = ?`).join(", ")} WHERE id = ?`).run(...e.map(([, v]) => v), id);
  }
  private unique<T>(fn: () => T): T {
    try { return fn(); } catch (e: any) {
      if (e.code === "SQLITE_CONSTRAINT_UNIQUE") throw new AppError("conflict", "Another workspace already has that name.");
      throw e;
    }
  }
  remove(id: number) { this.db.prepare("DELETE FROM workspaces WHERE id = ?").run(id); this.disconnect(id); }
  private disconnect(id: number) { const w = this.live.get(id); this.live.delete(id); void w?.backend.close().catch(() => {}); }
  async closeAll() { await Promise.all([...this.live.values()].map((w) => w.backend.close().catch(() => {}))); }

  // ---- per-peer client data ----
  private ctx = (ws: number, pk: string, f: string) => `peer:${ws}:${pk}:${f}`;
  peerRows(ws: number) {
    return new Map((this.db.prepare("SELECT * FROM peer_data WHERE workspace_id = ?").all(ws) as PeerRow[]).map((r) => [r.public_key, r]));
  }
  peerRow(ws: number, pk: string) { return this.db.prepare("SELECT * FROM peer_data WHERE workspace_id = ? AND public_key = ?").get(ws, pk) as PeerRow | undefined; }
  peerSecrets(ws: number, pk: string) {
    const r = this.peerRow(ws, pk);
    return {
      privateKey: r?.private_key ? this.vault.open(r.private_key, this.ctx(ws, pk, "key")) : null,
      psk: r?.psk ? this.vault.open(r.psk, this.ctx(ws, pk, "psk")) : null,
    };
  }
  savePeer(ws: number, pk: string, p: { privateKey?: string | null; psk?: string | null; dns?: string[] | null; clientRoutes?: string[] | null; mtu?: number | null }) {
    const seal = (v: string | null | undefined, f: string) => (v ? this.vault.seal(v, this.ctx(ws, pk, f)) : v);
    const cols: Record<string, unknown> = { private_key: seal(p.privateKey, "key"), psk: seal(p.psk, "psk"), dns: json(p.dns), client_routes: json(p.clientRoutes), mtu: p.mtu };
    const e = Object.entries(cols).filter(([, v]) => v !== undefined);
    this.db.transaction(() => {
      this.db.prepare("INSERT OR IGNORE INTO peer_data (workspace_id, public_key, updated_at) VALUES (?,?,?)").run(ws, pk, Date.now());
      this.db.prepare(`UPDATE peer_data SET updated_at = ?${e.map(([k]) => `, ${k} = ?`).join("")} WHERE workspace_id = ? AND public_key = ?`).run(Date.now(), ...e.map(([, v]) => v), ws, pk);
    })();
  }
  dropPeer(ws: number, pk: string) { this.db.prepare("DELETE FROM peer_data WHERE workspace_id = ? AND public_key = ?").run(ws, pk); }

  tunnelRows(ws: number) {
    return new Map((this.db.prepare("SELECT * FROM tunnel_settings WHERE workspace_id = ?").all(ws) as TunnelRow[]).map((r) => [r.tunnel, r]));
  }
  saveTunnel(ws: number, name: string, p: { endpointHost?: string; endpointPort?: number | null; dns?: string[] | null; clientRoutes?: string[] | null }) {
    const e = Object.entries({ endpoint_host: p.endpointHost, endpoint_port: p.endpointPort, dns: json(p.dns), client_routes: json(p.clientRoutes) }).filter(([, v]) => v !== undefined);
    if (!e.length) return;
    this.db.prepare("INSERT OR IGNORE INTO tunnel_settings (workspace_id, tunnel) VALUES (?,?)").run(ws, name);
    this.db.prepare(`UPDATE tunnel_settings SET ${e.map(([k]) => `${k} = ?`).join(", ")} WHERE workspace_id = ? AND tunnel = ?`).run(...e.map(([, v]) => v), ws, name);
  }
  dropTunnel(ws: number, name: string) { this.db.prepare("DELETE FROM tunnel_settings WHERE workspace_id = ? AND tunnel = ?").run(ws, name); }
}

const json = (v: unknown) => (v === undefined ? undefined : v === null ? null : JSON.stringify(v));
export const list = (v: string | null | undefined): string[] | null => (v ? JSON.parse(v) : null);
