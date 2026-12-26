import { afterEach, beforeEach, expect, it } from "vitest";
import { totpAt } from "../src/crypto/totp.ts";
import { baseState, peer, startFake, tunnel, type Fake } from "./fake-pfrest.ts";
import { Client, enc, PW, spec, startPortal, type Portal } from "./helpers.ts";

let a: Fake, b: Fake, portal: Portal, A: number, B: number;
const mk = (n: string) => { const s = baseState(); s.tunnels.push(tunnel("tun_wg0", { descr: n, addresses: [{ address: "10.0.10.1", mask: 24 }] })); s.peers.push(peer("tun_wg0", "10.0.10.2", { descr: `${n} peer` })); return s; };
beforeEach(async () => {
  [a, b] = await Promise.all([startFake(mk("A")), startFake(mk("B"))]);
  portal = await startPortal(); A = await portal.addWorkspace(a, "A"); B = await portal.addWorkspace(b, "B");
});
afterEach(async () => { await portal.app.close(); await Promise.all([a.close(), b.close()].map((p) => p.catch(() => {}))); });

/** Every workspace route with the least role that may use it. */
const routes = (w: number, pk: string): [string, string, unknown, "readonly" | "operator" | "admin" | "owner"][] => {
  const u = `/api/workspaces/${w}`, p = `${u}/peers/${pk}`;
  return [
    ["GET", u, , "readonly"], ["GET", `${u}/state`, , "readonly"], ["GET", `${u}/audit`, , "readonly"],
    ["POST", `${u}/peers`, {}, "operator"], ["PATCH", p, { name: 1 }, "operator"], ["PUT", `${p}/rules`, {}, "operator"], ["PUT", `${p}/key`, {}, "operator"],
    ["GET", `${p}/config`, , "operator"], ["GET", `${p}/qr`, , "operator"],
    ["POST", `${u}/tunnels`, {}, "admin"], ["PATCH", `${u}/tunnels/x`, { mtu: 1 }, "admin"], ["DELETE", `${u}/tunnels/x`, , "admin"], ["PATCH", `${u}/defaults`, { keepalive: -1 }, "admin"],
    ["POST", `${u}/rules`, {}, "admin"], ["PATCH", `${u}/rules/1`, {}, "admin"], ["DELETE", `${u}/rules/1`, , "admin"], ["POST", `${u}/aliases`, {}, "admin"], ["PATCH", `${u}/aliases/x`, {}, "admin"], ["DELETE", `${u}/aliases/x`, , "admin"],
    ["POST", `${u}/import/preview`, {}, "admin"], ["POST", `${u}/import/commit`, {}, "admin"], ["GET", `${u}/audit.csv`, , "admin"],
    ["PATCH", u, { name: "" }, "owner"], ["DELETE", `/api/workspaces/${w}`, , "owner"], ["GET", "/api/users", , "owner"], ["GET", "/api/audit", , "owner"], ["GET", "/api/audit.csv", , "owner"], ["GET", "/api/audit/removed-workspaces", , "owner"], ["POST", "/api/workspaces/test", {}, "owner"],
    ["GET", `/api/workspaces/${w}/repair`, , "owner"], ["GET", `/api/workspaces/${w}/undo`, , "owner"], ["POST", `/api/workspaces/${w}/repair`, {}, "owner"], ["POST", "/api/setups", {}, "owner"], ["GET", "/api/setups/x", , "owner"], ["POST", "/api/setups/x/finish", {}, "owner"],
  ];
};

it("enforces the role on every route", async () => {
  const rank = { readonly: 0, operator: 1, admin: 2, owner: 3 }, pk = enc(a.state.peers[0]!.publickey);
  for (const role of ["readonly", "operator", "admin"] as const) {
    const c = await portal.user(role, [[A, role]]);
    for (const [m, u, body, least] of routes(A, pk)) {
      const s = (await c.raw(m, u, body)).statusCode;
      if (rank[role] < rank[least]) expect([role, m, u, s]).toEqual([role, m, u, 403]);
      else expect([role, m, u, s === 401 || s === 403]).toEqual([role, m, u, false]);
    }
  }
});

it("hides other workspaces completely", async () => {
  const c = await portal.user("sara", [[A, "admin"]]);
  expect((await c.ok("GET", "/api/workspaces")).map((w: any) => w.name)).toEqual(["A"]);
  for (const [m, u, body, least] of routes(B, enc(b.state.peers[0]!.publickey))) if (least !== "owner" || u === `/api/workspaces/${B}`) {
    expect([m, u, (await c.raw(m, u, body)).statusCode]).toEqual([m, u, 404]);
  }
  expect((await c.raw("GET", "/api/workspaces/999/state")).json()).toEqual((await c.raw("GET", `/api/workspaces/${B}/state`)).json());
  expect((await c.raw("GET", `/api/workspaces/${A}/peers/${enc(b.state.peers[0]!.publickey)}/config`)).statusCode).toBe(404);
});

it("requires a session, a matching token and the same origin", async () => {
  const anon = new Client(portal.app);
  for (const [m, u, body] of routes(A, "x")) expect((await anon.raw(m, u, body)).statusCode).toBe(401);
  expect((await portal.owner.raw("PATCH", `/api/workspaces/${A}/defaults`, { keepalive: 20 }, { "x-csrf-token": "no" })).statusCode).toBe(403);
  expect((await portal.owner.raw("PATCH", `/api/workspaces/${A}/defaults`, { keepalive: 20 }, { origin: "https://evil.example" })).statusCode).toBe(403);
  const r = await anon.raw("POST", "/api/login", { username: "owner", password: PW });
  expect(r.headers["set-cookie"]).toMatch(/HttpOnly; Secure; SameSite=Strict/);
});

it("keeps one firewall working when the other is down, and says how old the data is", async () => {
  await Promise.all([portal.state(A), portal.state(B)]);
  await b.close();
  await portal.owner.raw("PATCH", `/api/workspaces/${B}/peers/${enc(b.state.peers[0]!.publickey)}`, { enabled: false });
  const sb = await portal.state(B);
  expect(sb).toMatchObject({ stale: true, problem: { kind: "fw_unreachable" } });
  expect(sb.peers[0]!.name).toBe("B peer");
  await portal.owner.ok("POST", `/api/workspaces/${A}/peers`, { name: "New", tunnel: "tun_wg0", rules: [] });
  expect((await portal.state(A)).stale).toBe(false);
});

it("explains a missing package, a bad key and an untrusted certificate", async () => {
  const test = async (o: object) => (await portal.owner.ok("POST", "/api/workspaces/test", { url: a.url, apiKey: a.key, ca: null, workspaceId: A, ...o })).checks[0].detail;
  const { testCert } = await import("./cert.ts"), ca = testCert().cert;
  expect(await test({})).toMatch(/certificate could not be verified/);
  expect(await test({ ca, apiKey: "wrong-key-123" })).toMatch(/refused the API key/);
  expect(await test({ ca, url: a.url.replace("127.0.0.1", "127.0.0.2") , apiKey: a.key })).toMatch(/did not respond|not valid for the address/);
  a.packageRemoved = true;
  expect(await test({ ca })).toMatch(/removes the REST API package/);
  a.packageRemoved = false;
  expect(await test({ ca, apiKey: undefined })).toMatch(/pfSense 2.9.0/);
  // the stored key must not be sent somewhere new
  expect((await portal.owner.raw("POST", "/api/workspaces/test", { url: "https://127.0.0.1:1", ca, workspaceId: A })).statusCode).toBe(400);
  expect((await portal.owner.raw("PATCH", `/api/workspaces/${A}`, { url: "https://127.0.0.1:1" })).statusCode).toBe(400);
});

it("signs in with two-factor codes that work once, and with recovery codes", async () => {
  const { secret } = await portal.owner.ok("POST", "/api/me/totp/start");
  const step = () => Math.floor(Date.now() / 30_000);
  const { recoveryCodes } = await portal.owner.ok("POST", "/api/me/totp/confirm", { code: totpAt(secret, step()) });
  const c = new Client(portal.app), go = (code?: string) => c.raw("POST", "/api/login", { username: "owner", password: PW, code });
  expect((await go()).json()).toEqual({ needCode: true });
  expect((await go(totpAt(secret, step() - 1))).statusCode).toBe(401); // at or before the last used step
  expect((await go(totpAt(secret, step() + 1))).statusCode).toBe(200);
  expect((await go(recoveryCodes[0])).statusCode).toBe(200);
  expect((await go(recoveryCodes[0])).statusCode).toBe(401);
});

it("slows down guessing and ends sessions when access is removed", async () => {
  const c = await portal.user("sara", [[A, "admin"]]), x = new Client(portal.app);
  for (let i = 0; i < 5; i++) expect((await x.raw("POST", "/api/login", { username: "sara", password: "wrong" })).statusCode).toBe(401);
  expect((await x.raw("POST", "/api/login", { username: "sara", password: PW })).json().message).toMatch(/Too many/);
  const id = (await portal.owner.ok("GET", "/api/users")).find((u: any) => u.username === "sara").id;
  await portal.owner.ok("PATCH", `/api/users/${id}`, { disabled: true });
  expect((await c.raw("GET", "/api/workspaces")).statusCode).toBe(401);
  const me = (await portal.owner.ok("GET", "/api/users")).find((u: any) => u.username === "owner").id;
  expect((await portal.owner.raw("PATCH", `/api/users/${me}`, { isOwner: false })).statusCode).toBe(409);
});

it("audits everything without leaking secrets, and the log cannot be edited", async () => {
  const u = `/api/workspaces/${A}`, r = await portal.owner.ok("POST", `${u}/peers`, { name: "Laptop", tunnel: "tun_wg0", rules: [spec()] });
  const P = `${u}/peers/${enc(r.publicKey)}`;
  const conf: string = await portal.owner.ok("GET", `${P}/config`);
  await portal.owner.ok("GET", `${P}/qr`);
  await portal.owner.ok("PATCH", P, { enabled: false });
  a.fail((m) => m === "DELETE");
  await portal.owner.raw("DELETE", P);
  const log = await portal.owner.ok("GET", `${u}/audit`);
  expect(log.map((e: any) => [e.action, e.result])).toEqual([["peer.remove", "failed"], ["peer.disable", "ok"], ["peer.qr_view", "ok"], ["peer.config_download", "ok"], ["peer.create", "ok"], ["workspace.create", "ok"]]);
  expect(log[1]).toMatchObject({ username: "owner", target: "Laptop", detail: { before: { enabled: true }, after: { enabled: false } } });
  const secrets = [/PrivateKey = (.*)/.exec(conf)![1]!, /PresharedKey = (.*)/.exec(conf)![1]!, a.key, PW, a.state.tunnels[0]!.privatekey];
  const seen = JSON.stringify([log, await portal.state(A), await portal.owner.ok("GET", u), await portal.owner.ok("GET", "/api/users"), await portal.owner.ok("GET", "/api/audit.csv"),
    portal.db.prepare("SELECT * FROM peer_data").all(), portal.db.prepare("SELECT * FROM workspaces").all()]);
  for (const s of secrets) expect(seen).not.toContain(s);
  expect(() => portal.db.prepare("DELETE FROM audit").run()).toThrow(/append-only/);
  await portal.owner.ok("DELETE", u);
  expect((await portal.owner.ok("GET", "/api/audit")).length).toBeGreaterThan(5);
  expect(a.state.peers).toHaveLength(2);
});

it("filters the audit log by workspace, including removed ones, and by date", async () => {
  const o = portal.owner, names = async (q: string) => [...new Set((await o.ok("GET", `/api/audit?${q}`)).map((e: any) => e.workspaceName))];
  await portal.user("sara", [[A, "admin"]]);
  await o.ok("PATCH", `/api/workspaces/${B}/defaults`, { keepalive: 20 });
  expect(await names(`workspace=${A}`)).toEqual(["A"]);
  expect(await names("workspace=none")).toEqual([null]);
  expect((await names("")).sort()).toEqual(["A", "B", null]);
  expect(await o.ok("GET", "/api/audit/removed-workspaces")).toEqual([]);
  await o.ok("DELETE", `/api/workspaces/${B}`);
  expect(await o.ok("GET", "/api/audit/removed-workspaces")).toEqual([{ id: B, name: "B" }]);
  expect((await o.ok("GET", `/api/audit?workspace=${B}`)).map((e: any) => e.action)).toEqual(["workspace.remove", "workspace.defaults", "workspace.create"]);
  const csv: string = await o.ok("GET", `/api/audit.csv?workspace=${B}`);
  expect(csv).toContain("workspace.defaults"); expect(csv).not.toContain("user.create");
  expect((await o.raw("GET", "/api/audit?workspace=x")).statusCode).toBe(400);
  expect(await o.ok("GET", `/api/audit?since=${Date.now() + 60_000}`)).toEqual([]);
  expect((await o.ok("GET", `/api/audit?since=${Date.now() - 60_000}`)).length).toBeGreaterThan(3);
});
