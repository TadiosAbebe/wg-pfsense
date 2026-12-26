import type { FastifyInstance } from "fastify";
import { spawnSync } from "node:child_process";
import { randomBytes } from "node:crypto";
import { buildApp, COOKIE, type Ctx } from "../src/app.ts";
import { Vault } from "../src/crypto/vault.ts";
import { openDb, type Db } from "../src/db/index.ts";
import type { RuleSpec, WorkspaceState } from "../../shared/types.ts";
import { testCert } from "./cert.ts";
import type { Fake } from "./fake-pfrest.ts";

/** Whether to check against the real WireGuard tools. Always in CI, so that they cannot be skipped there unnoticed. */
export const WG_TOOLS = !!process.env.CI || spawnSync("unshare", ["-rn", "sh", "-c", "command -v wg wg-quick && ip link add wgt type wireguard"]).status === 0;

export const PW = "correct horse battery";
export const enc = (pk: string) => Buffer.from(pk, "base64").toString("base64url");
export const spec = (o: Partial<RuleSpec> = {}): RuleSpec => ({ action: "pass", protocol: "any", destination: "any", port: "", log: false, descr: "", ...o });

/** Does to a pretend firewall what the setup script does to pfSense: accept the key, print a code. */
export function runScript(f: Fake, script: string, ca: string | null = testCert().cert) {
  const value = (n: string) => new RegExp(`const ${n} = '([^']+)'`).exec(script)![1]!;
  f.keyHash = value("WGP_KEY_HASH"); f.packageRemoved = false;
  return `pfSense 2.9.0\n\nWGP1.${Buffer.from(JSON.stringify({ id: value("WGP_ID"), ca })).toString("base64url")}.END\n\nFinished.\n`;
}

export class Client {
  cookie = ""; csrf = "";
  constructor(readonly app: FastifyInstance) {}
  async raw(method: string, url: string, body?: unknown, headers: Record<string, string> = {}) {
    const r = await this.app.inject({ method: method as any, url, headers: { ...(this.cookie && { cookie: `${COOKIE}=${this.cookie}` }), "x-csrf-token": this.csrf, ...headers }, ...(body !== undefined && { payload: body as any }) });
    const c = r.cookies.find((x) => x.name === COOKIE);
    if (c) this.cookie = c.value;
    return r;
  }
  async ok<T = any>(method: string, url: string, body?: unknown): Promise<T> {
    const r = await this.raw(method, url, body);
    if (r.statusCode !== 200) throw new Error(`${method} ${url}: ${r.statusCode} ${r.body}`);
    return r.headers["content-type"]?.includes("json") ? r.json() : (r.body as T);
  }
  async signIn(username: string, password = PW, code?: string) {
    const r = await this.ok("POST", "/api/login", { username, password, code });
    this.csrf = (await this.ok("GET", "/api/session")).csrf ?? "";
    return r;
  }
}

export interface Portal { app: FastifyInstance; ctx: Ctx; db: Db; owner: Client; state: (ws: number) => Promise<WorkspaceState>; addWorkspace: (f: Fake, name?: string) => Promise<number>; user: (name: string, m: [number, string][]) => Promise<Client> }

export async function startPortal(): Promise<Portal> {
  const vault = new Vault(randomBytes(32)), db = openDb(":memory:", vault);
  const { app, ctx } = await buildApp({ db, vault, cookieSecure: true });
  const owner = new Client(app);
  await owner.ok("POST", "/api/setup", { token: ctx.auth.setupToken, username: "owner", password: PW });
  owner.csrf = (await owner.ok("GET", "/api/session")).csrf;
  return {
    app, ctx, db, owner,
    state: (ws) => owner.ok("GET", `/api/workspaces/${ws}/state`),
    addWorkspace: async (f, name = "Bole") => (await owner.ok("POST", "/api/workspaces", { name, colour: "petrol", url: f.url, apiKey: f.key, ca: testCert().cert, endpointHost: "vpn.example.com" })).id,
    user: async (name, m) => {
      await owner.ok("POST", "/api/users", { username: name, password: PW, isOwner: false, memberships: m.map(([workspaceId, role]) => ({ workspaceId, role })) });
      const c = new Client(app); await c.signIn(name); return c;
    },
  };
}
