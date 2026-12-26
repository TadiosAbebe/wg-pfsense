import { afterEach, beforeEach, expect, it } from "vitest";
import { readFileSync } from "node:fs";
import { PRIVILEGES, setupScript } from "../src/services/setup-script.ts";
import { startFake, type Fake } from "./fake-pfrest.ts";
import { runScript, startPortal, type Portal } from "./helpers.ts";

let f: Fake, portal: Portal;
beforeEach(async () => { f = await startFake(); portal = await startPortal(); portal.ctx.setups.retryMs = 20; });
afterEach(async () => { await portal.app.close(); await f.close(); });
const start = (o: object = {}) => portal.owner.ok("POST", "/api/setups", { name: "Bole", colour: "petrol", url: f.url, endpointHost: "vpn.example.com", ...o });
const finish = (id: string, code: string) => portal.owner.raw("POST", `/api/setups/${id}/finish`, { code });

it("connects a firewall without the key ever leaving the portal", async () => {
  const s = await start(), code = runScript(f, s.script);
  const r = (await finish(s.id, code)).json();
  expect(r.checks.every((c: any) => c.ok)).toBe(true);
  expect((await portal.state(r.id)).stale).toBe(false);
  const ws = portal.ctx.workspaces, key = ws.apiKey(ws.row(r.id)!);
  expect(key).toMatch(/^[0-9a-f]{64}$/);
  expect(JSON.stringify([s, r, code, portal.db.prepare("SELECT * FROM audit").all(), portal.db.prepare("SELECT * FROM workspaces").all()])).not.toContain(key);
  expect(portal.db.prepare("SELECT count(*) FROM setups").pluck().get()).toBe(0);
  expect((await finish(s.id, code)).statusCode).toBe(404);
});

it("shows the same script after a reload and keeps the setup when a check fails", async () => {
  const s = await start();
  expect((await portal.owner.ok("GET", `/api/setups/${s.id}`)).script).toBe(s.script);
  const code = runScript(f, s.script);
  f.fail((_, p) => p === "/firewall/rules", 403);
  const bad = (await finish(s.id, code)).json();
  expect(bad.id).toBeNull();
  expect(bad.checks.filter((c: any) => !c.ok).map((c: any) => c.label)).toEqual(["Firewall rules"]);
  f.clearFailures();
  expect((await finish(s.id, code)).json().id).toEqual(expect.any(Number));
});

it("waits while pfSense restarts its web interface", async () => {
  const s = await start(), code = runScript(f, s.script);
  f.packageRemoved = true; setTimeout(() => { f.packageRemoved = false; }, 50);
  expect((await finish(s.id, code)).json().id).toEqual(expect.any(Number));
});

it("refuses damaged codes, codes from another script, and unsafe or taken values", async () => {
  const s = await start(), other = await start({ name: "Legehar" }), code = runScript(f, s.script);
  expect((await finish(s.id, "WGP1.abc")).json().message).toMatch(/no complete connection code/);
  expect((await finish(s.id, "WGP1.abc.END")).json().message).toMatch(/damaged/);
  expect((await finish(other.id, code)).json().message).toMatch(/different setup script/);
  expect((await portal.owner.raw("POST", "/api/setups", { name: "X", colour: "moss", url: "https://a'b", endpointHost: "" })).statusCode).toBe(400);
  await finish(s.id, code);
  expect((await portal.owner.raw("POST", "/api/setups", { name: "bole", colour: "moss", url: f.url, endpointHost: "" })).statusCode).toBe(409);
  expect(() => setupScript({ id: "a", host: "x'; evil(); '", keyHash: "0".repeat(64) })).toThrow();
});

it("repairs a firewall that lost the package, with the stored key", async () => {
  const id = await portal.addWorkspace(f), u = `/api/workspaces/${id}/repair`;
  f.packageRemoved = true;
  const { script } = await portal.owner.ok("GET", u);
  expect(script).not.toContain(f.key);
  const r = await portal.owner.ok("POST", u, { code: runScript(f, script) });
  expect(r.ok).toBe(true);
  expect((await portal.state(id)).stale).toBe(false);
});

it("skips installed packages and lists the same privileges as the README", async () => {
  const { script } = await start({ url: "https://[fd00::1]" });
  expect(script).toContain("const WGP_HOST = 'fd00::1';");
  for (const p of ["WireGuard", "RESTAPI"]) expect(script).toContain(`if (wgp_installed('pfSense-pkg-${p}')) wgp_say(`);
  expect(script).not.toMatch(/@[A-Z]+@|\?>/);
  expect(script).toContain("'api-v2-status-wireguard-tunnels-get',");
  const readme = readFileSync("README.md", "utf8");
  expect([...readme.matchAll(/^\/api\/v2(\S+) (GET|POST|PATCH|DELETE)$/gm)].map((m) => [m[1], m[2]])).toEqual(PRIVILEGES);
});

it("offers a script that undoes the setup but keeps the packages", async () => {
  const s = await start(), { id } = (await finish(s.id, runScript(f, s.script))).json();
  const { script } = await portal.owner.ok("GET", `/api/workspaces/${id}/undo`), hash = (t: string) => /WGP_KEY_HASH = '(\w+)'/.exec(t)![1];
  expect(hash(script)).toBe(hash(s.script));
  expect(script).toContain("const WGP_STEPS = ['undo'];");
  expect(script).not.toMatch(/@[A-Z]+@|\?>|pkg-static (add|delete)|pfSense-upgrade/);
});
