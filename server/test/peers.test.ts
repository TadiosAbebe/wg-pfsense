import { execFileSync } from "node:child_process";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, expect, it } from "vitest";
import { derivePublicKey } from "../src/crypto/wg.ts";
import { baseState, peer, rule, startFake, tunnel, type Fake } from "./fake-pfrest.ts";
import { enc, spec, startPortal, WG_TOOLS, type Portal } from "./helpers.ts";

let fw: Fake, portal: Portal, ws: number;
const url = (s = "") => `/api/workspaces/${ws}${s}`;
beforeEach(async () => {
  const s = baseState();
  s.tunnels.push(tunnel("tun_wg0", { descr: "Staff", addresses: [{ address: "10.0.10.1", mask: 24 }] }));
  s.peers.push(peer("tun_wg0", "10.0.10.2", { descr: "Abebe" }), peer("tun_wg0", "10.0.10.3", { descr: "Sara" }), peer("tun_wg0", "10.0.10.4", { descr: "Dawit" }));
  fw = await startFake(s); portal = await startPortal(); ws = await portal.addWorkspace(fw);
});
afterEach(async () => { await portal.app.close(); await fw.close(); });
const create = (o: object = {}) => portal.owner.ok("POST", url("/peers"), { name: "Laptop", tunnel: "tun_wg0", rules: [spec()], ...o });
const byName = (n: string) => fw.state.peers.find((p) => p.descr === n);

it("creates a working peer from just a name", async () => {
  const r = await create();
  expect(r).toMatchObject({ allowedIps: ["10.0.10.5/32"], hasClientKey: true, warnings: [] });
  expect(byName("Laptop")).toMatchObject({ enabled: true, tun: "tun_wg0", publickey: r.publicKey });
  expect(fw.activePeers()).toContain(r.publicKey);
  const mine = fw.state.rules.find((x) => x.source === "10.0.10.5")!;
  expect(mine).toMatchObject({ interface: ["WireGuard"], type: "pass", destination: "any" });
  expect(mine.descr).toMatch(/^Laptop \[wgp:.{12}\]$/);
  const v = (await portal.state(ws)).peers.find((p) => p.name === "Laptop")!;
  expect(v).toMatchObject({ rules: [spec()], hasClientKey: true, status: "idle" });
});

it("produces a config that the wg tools accept, and serves its QR", async (ctx) => {
  await portal.owner.ok("PATCH", url("/defaults"), { endpointHost: "203.0.113.10" }); // an address, so nothing needs DNS
  const r = await create();
  const res = await portal.owner.raw("GET", url(`/peers/${enc(r.publicKey)}/config`));
  expect(res.headers["content-disposition"]).toContain('filename="Laptop.conf"');
  expect(res.headers["cache-control"]).toBe("no-store");
  const text = res.body, get = (k: string) => new RegExp(`^${k} = (.*)$`, "m").exec(text)?.[1];
  expect(derivePublicKey(get("PrivateKey")!)).toBe(r.publicKey);
  expect(get("PublicKey")).toBe(fw.state.tunnels[0]!.publickey);
  expect(get("PresharedKey")).toBe(byName("Laptop")!.presharedkey);
  expect(get("Endpoint")).toBe("203.0.113.10:51820");
  const svg = await portal.owner.raw("GET", url(`/peers/${enc(r.publicKey)}/qr`));
  expect(svg.headers["content-type"]).toContain("svg");
  if (!WG_TOOLS) return ctx.skip("the WireGuard tools are not available");
  const d = mkdtempSync(join(tmpdir(), "wgp-"));
  try {
    writeFileSync(join(d, "wgt.conf"), text, { mode: 0o600 });
    // Loads the config into a real interface inside a private, unprivileged network namespace.
    const script = `ip link add wgt type wireguard && wg-quick strip ${d}/wgt.conf > ${d}/s && wg setconf wgt ${d}/s && wg show wgt dump`;
    const dump = execFileSync("unshare", ["-rn", "sh", "-c", script], { encoding: "utf8" });
    expect(dump).toContain(r.publicKey);
    expect(dump).toContain("0.0.0.0/0,::/0");
  } finally { rmSync(d, { recursive: true }); }
});

it("hits the right peer after ids shift on the firewall", async () => {
  await portal.state(ws);
  const dawit = byName("Dawit")!.publickey;
  fw.state.peers.shift(); // someone removes a peer in pfSense; every id moves
  await portal.owner.ok("PATCH", url(`/peers/${enc(dawit)}`), { enabled: false });
  expect(fw.state.peers.map((p) => [p.descr, p.enabled])).toEqual([["Sara", true], ["Dawit", false]]);
  expect(fw.activePeers()).not.toContain(dawit);
});

it("serialises simultaneous creates without reusing an address", async () => {
  const rs = await Promise.all(Array.from({ length: 6 }, (_, i) => create({ name: `P${i}` })));
  expect(new Set(rs.map((r) => r.allowedIps[0])).size).toBe(6);
  expect(new Set(fw.state.rules.map((r) => r.tracker)).size).toBe(fw.state.rules.length);
});

it("rolls back rules and stored keys when pfSense refuses the peer", async () => {
  const rules = structuredClone(fw.state.rules);
  fw.fail((m, p) => m === "POST" && p === "/vpn/wireguard/peer", 400, "Nope");
  const r = await portal.owner.raw("POST", url("/peers"), { name: "X", tunnel: "tun_wg0", rules: [spec(), spec({ action: "block" })] });
  expect(r.statusCode).toBe(422);
  expect(r.json().message).toContain("Nope");
  expect(fw.state.rules).toEqual(rules);
  expect(portal.db.prepare("SELECT count(*) FROM peer_data").pluck().get()).toBe(0);
});

it("removes the peer before its rules, and only its own rules", async () => {
  fw.state.rules.push(rule({ type: "pass", interface: ["WireGuard"], source: "10.0.10.0/24", destination: "10.20.0.0/24", descr: "Mine" }));
  const r = await create({ rules: [spec({ destination: "Servers" }), spec({ action: "block" })] });
  fw.log.length = 0;
  await portal.owner.ok("DELETE", url(`/peers/${enc(r.publicKey)}`));
  expect(fw.log[0]).toBe("DELETE /vpn/wireguard/peer");
  expect(fw.state.rules.map((x) => x.descr)).toEqual(["Default allow LAN to any", "Mine"]);
  expect(portal.db.prepare("SELECT count(*) FROM peer_data").pluck().get()).toBe(0);
});

it("puts new rules after specific rules and above the catch-all", async () => {
  fw.state.rules.push(
    rule({ type: "block", interface: ["WireGuard"], source: "any", destination: "192.168.1.0/24", descr: "Protect LAN" }),
    rule({ type: "pass", interface: ["WireGuard"], source: "any", destination: "any", descr: "Allow all" }),
  );
  await create({ rules: [spec({ destination: "Servers", protocol: "tcp", port: "443" }), spec({ action: "block" })] });
  expect(fw.state.rules.slice(1).map((r) => r.descr.replace(/ \[.*/, ""))).toEqual(["Protect LAN", "Laptop", "Laptop", "Allow all"]);
  const v = (await portal.state(ws)).peers.find((p) => p.name === "Laptop")!;
  expect(v.warnings).toEqual([]);
  expect(v.openBy).toBeNull();
  expect((await portal.state(ws)).peers.find((p) => p.name === "Sara")!.openBy).toBe("Allow all");
});

it("warns when an access list has no effect or leaves a gap", async () => {
  fw.state.rules.push(rule({ type: "pass", interface: ["WireGuard"], source: "any", destination: "any", descr: "Allow all" }));
  const r = await create({ rules: [spec({ destination: "Servers" })] });
  const warn = async () => (await portal.state(ws)).peers.find((p) => p.name === "Laptop")!.warnings.join();
  expect(await warn()).toMatch(/still allowed by "Allow all"/);
  fw.state.rules.splice(0, 0, fw.state.rules.pop()!); // moved to the top in pfSense
  await portal.owner.ok("PATCH", url(`/peers/${enc(r.publicKey)}`), { keepalive: 20 });
  expect(await warn()).toMatch(/checked first and matches all/);
});

it("replaces an access list, keeps names in step, and follows an address change", async () => {
  const { publicKey } = await create(), P = url(`/peers/${enc(publicKey)}`);
  const list = [spec({ protocol: "tcp", destination: "Servers", port: "WebPorts", descr: "Web" }), spec({ action: "block", log: true })];
  await portal.owner.ok("PUT", `${P}/rules`, list);
  expect((await portal.state(ws)).peers.find((p) => p.name === "Laptop")!.rules).toEqual(list);
  await portal.owner.ok("PATCH", P, { name: "Phone", allowedIps: ["10.0.10.50/32"] });
  expect(fw.state.rules.filter((r) => /wgp:/.test(r.descr)).map((r) => [r.source, r.descr.replace(/ \[.*/, "")])).toEqual([["10.0.10.50", "Phone: Web"], ["10.0.10.50", "Phone"]]);
  const n = fw.log.length;
  await portal.owner.ok("PUT", `${P}/rules`, list);
  expect(fw.log.length).toBe(n); // saving the same list writes nothing
});

it("does not touch rules that carry options set in pfSense", async () => {
  const { publicKey } = await create();
  fw.state.rules.at(-1)!.gateway = "WAN2";
  const r = await portal.owner.raw("PUT", url(`/peers/${enc(publicKey)}/rules`), []);
  expect(r.statusCode).toBe(409);
  expect(r.json().message).toContain("gateway");
});

it("refuses taken and reserved addresses", async () => {
  for (const [ip, why] of [["10.0.10.3/32", /Sara/], ["10.0.10.1/32", /own address/]] as const) {
    const r = await portal.owner.raw("POST", url("/peers"), { name: "X", tunnel: "tun_wg0", rules: [], allowedIps: [ip] });
    expect(r.statusCode).toBe(409); expect(r.json().message).toMatch(why);
  }
});

it("regenerates and supplies keys", async () => {
  const sara = byName("Sara")!;
  const P = url(`/peers/${enc(sara.publickey)}`);
  expect((await portal.owner.raw("GET", `${P}/config`)).statusCode).toBe(409);
  expect((await portal.owner.raw("PUT", `${P}/key`, { privateKey: byName("Dawit")!._private })).statusCode).toBe(400);
  await portal.owner.ok("PUT", `${P}/key`, { privateKey: sara._private });
  expect(await portal.owner.ok("GET", `${P}/config`)).toContain(sara._private);
  await portal.owner.ok("PUT", `${P}/rules`, [spec()]);
  const { publicKey } = await portal.owner.ok("POST", `${P}/regenerate`);
  expect(byName("Sara")!.publickey).toBe(publicKey);
  const v = (await portal.state(ws)).peers.find((p) => p.name === "Sara")!;
  expect(v).toMatchObject({ publicKey, hasClientKey: true, rules: [spec()] });
});

it("works on a tunnel assigned to an interface, and with ids instead of descriptions", async () => {
  fw.state.interfaces.push({ id: "opt1", if: "tun_wg0", enable: true, descr: "STAFFVPN", typev4: "static", ipaddr: "10.0.10.1", subnet: 24 });
  await create({ rules: [spec({ destination: "lan" })] });
  expect(fw.state.rules.at(-1)).toMatchObject({ interface: ["STAFFVPN"], destination: "LAN" });
  fw.state.api.represent_interfaces_as = "id";
  for (const r of fw.state.rules) { r.interface = r.interface.map((i: string) => ({ LAN: "lan", STAFFVPN: "opt1" })[i] ?? i); if (r.destination === "LAN") r.destination = "lan"; if (r.source === "LAN") r.source = "lan"; }
  await create({ name: "Two", rules: [spec({ destination: "lan" })] });
  expect(fw.state.rules.at(-1)).toMatchObject({ interface: ["opt1"], destination: "lan" });
  expect((await portal.owner.raw("PATCH", url("/tunnels/tun_wg0"), { enabled: false })).statusCode).toBe(409);
});

it("says when a change is saved but not yet active", async () => {
  (portal.ctx.workspaces.get(ws).backend as any).o.applyTimeoutMs = 200;
  fw.neverApply = true;
  expect((await create()).warnings.join()).toMatch(/not confirmed/);
});

it("manages tunnels with their WAN rule", async () => {
  const mk = (o: object) => portal.owner.raw("POST", url("/tunnels"), { descr: "Vendors", listenPort: 51821, addresses: ["10.0.20.1/24"], wanRule: true, ...o });
  expect((await mk({ listenPort: 51820 })).json().message).toMatch(/already used by Staff/);
  expect((await mk({ addresses: ["10.0.10.128/25"] })).json().message).toMatch(/overlaps/);
  const { name } = (await mk({})).json();
  expect(name).toBe("tun_wg1");
  const wan = () => fw.state.rules.filter((r) => r.interface[0] === "WAN");
  expect(wan()).toMatchObject([{ protocol: "udp", destination: "WAN:ip", destination_port: "51821" }]);
  await portal.owner.ok("PATCH", url(`/tunnels/${name}`), { listenPort: 51900 });
  expect(wan()).toMatchObject([{ destination_port: "51900" }]);
  expect((await portal.owner.raw("DELETE", url("/tunnels/tun_wg0"))).json().message).toMatch(/3 peers/);
  await portal.owner.ok("DELETE", url(`/tunnels/${name}`));
  expect(wan()).toEqual([]);
  expect(fw.state.tunnels).toHaveLength(1);
});
