import { strToU8, zipSync } from "fflate";
import { afterEach, beforeEach, expect, it } from "vitest";
import { generatePrivateKey } from "../src/crypto/wg.ts";
import { baseState, peer, rule, startFake, tunnel, type Fake } from "./fake-pfrest.ts";
import { enc, startPortal, type Portal } from "./helpers.ts";

let fw: Fake, portal: Portal, ws: number;
const url = (s: string) => `/api/workspaces/${ws}${s}`;
const b64 = (s: string | Uint8Array) => Buffer.from(s as any).toString("base64");
const conf = (key: string, server: string, extra = "") => `[Interface]\nPrivateKey = ${key}\nAddress = 10.0.10.2/32\nDNS = 10.0.0.53\n\n[Peer]\nPublicKey = ${server}\nEndpoint = 203.0.113.20:9004\nAllowedIPs = 10.0.0.0/8\n${extra}`;
beforeEach(async () => {
  const s = baseState();
  s.tunnels.push(tunnel("tun_wg0", { descr: "Staff", addresses: [{ address: "10.0.10.1", mask: 24 }] }));
  s.peers.push(peer("tun_wg0", "10.0.10.2", { descr: "Abebe" }), peer("tun_wg0", "10.0.10.3", { descr: "" }), peer("tun_wg0", "10.0.10.3", { descr: "Dawit" }));
  s.rules.push(
    rule({ type: "pass", interface: ["WireGuard"], source: "10.0.10.2", destination: "Servers", descr: "Abebe servers" }),
    rule({ type: "pass", interface: ["WireGuard"], source: "10.0.10.2", destination: "any", descr: "Abebe via WAN2", gateway: "WAN2" }),
    rule({ type: "pass", interface: ["WireGuard"], source: "10.0.10.0/24", destination: "any", descr: "Everyone" }),
  );
  fw = await startFake(s); portal = await startPortal(); ws = await portal.addWorkspace(fw);
  await portal.owner.ok("PATCH", url("/defaults"), { endpointHost: "" });
});
afterEach(async () => { await portal.app.close(); await fw.close(); });

it("previews without changing anything, then imports once", async () => {
  const [abebe, , dawit] = fw.state.peers, server = fw.state.tunnels[0]!.publickey;
  const zip = zipSync({ "vpn/abebe.conf": strToU8(conf(abebe!._private, server)), "notes.txt": strToU8("x"), "__MACOSX/a.conf": strToU8("x") });
  const files = [
    { name: "all.zip", data: b64(zip) }, { name: "stranger.conf", data: b64(conf(generatePrivateKey(), server)) },
    { name: "broken.conf", data: b64("hello") }, { name: "mikrotik.conf", data: b64(conf(dawit!._private, "2uolYfT9pdPi6nKCZI2rRTVZ25d9XbEgn1Nykp6rWHY=")) },
  ];
  const before = structuredClone(fw.state);
  const pv = await portal.owner.ok("POST", url("/import/preview"), { files });
  expect(fw.state).toEqual(before);
  expect(pv.files.map((f: any) => [f.file, f.result])).toEqual([["abebe.conf", "matched"], ["stranger.conf", "no_peer"], ["broken.conf", "invalid"], ["mikrotik.conf", "other_server"]]);
  expect(pv.peers.map((p: any) => p.key)).toEqual(["in_upload", "missing", "missing"]);
  expect(pv.peers[1].problems).toEqual(["No name", 'Its address overlaps with "Dawit"']);
  expect(pv.rules.map((r: any) => [r.descr, r.eligible])).toEqual([["Abebe servers", true], ["Abebe via WAN2", false]]);
  expect(pv.suggestedEndpoint).toBe("203.0.113.20");
  expect(JSON.stringify(pv)).not.toContain(abebe!._private);

  const body = { files, takeRules: before.rules.map((r) => r.tracker), names: { [fw.state.peers[1]!.publickey]: "Printer" }, endpointHost: "203.0.113.20" };
  expect(await portal.owner.ok("POST", url("/import/commit"), body)).toMatchObject({ keys: 1, rules: 1, renamed: 1, warnings: [] });
  const strip = (r: any) => ({ ...r, descr: "" });
  expect(fw.state.rules.map(strip)).toEqual(before.rules.map(strip));
  expect(fw.state.rules.map((r) => r.descr.replace(/\[wgp:.{12}\]/, "*"))).toEqual(["Default allow LAN to any", "Abebe servers *", "Abebe via WAN2", "Everyone"]);
  expect(fw.state.peers.map((p) => [p.descr, p.publickey])).toEqual([["Abebe", abebe!.publickey], ["Printer", before.peers[1]!.publickey], ["Dawit", dawit!.publickey]]);

  const c: string = await portal.owner.ok("GET", url(`/peers/${enc(abebe!.publickey)}/config`));
  expect(c).toContain(abebe!._private); expect(c).toContain("DNS = 10.0.0.53"); expect(c).toContain("AllowedIPs = 10.0.0.0/8"); expect(c).toContain("Endpoint = 203.0.113.20:51820");

  const writes = fw.log.length;
  expect(await portal.owner.ok("POST", url("/import/commit"), { ...body, names: {} })).toMatchObject({ keys: 0, rules: 0, renamed: 0 });
  expect(fw.log.length).toBe(writes);
});

it("refuses oversized and damaged archives", async () => {
  const bomb = zipSync({ "a.conf": new Uint8Array(5_000_000) });
  expect(bomb.length).toBeLessThan(20_000);
  const big = await portal.owner.raw("POST", url("/import/preview"), { files: [{ name: "bomb.zip", data: b64(bomb) }] });
  expect([big.statusCode, big.json().message]).toEqual([400, "bomb.zip is too large to import."]);
  const bad = await portal.owner.raw("POST", url("/import/preview"), { files: [{ name: "bad.zip", data: b64("PK\x03\x04garbage") }] });
  expect(bad.statusCode).toBe(400);
});
