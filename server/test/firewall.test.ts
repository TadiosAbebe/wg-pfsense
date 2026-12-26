import { afterEach, beforeEach, expect, it } from "vitest";
import { baseState, peer, rule, startFake, tunnel, type Fake } from "./fake-pfrest.ts";
import { enc, spec, startPortal, type Portal } from "./helpers.ts";

let fw: Fake, portal: Portal, ws: number;
const url = (s = "") => `/api/workspaces/${ws}${s}`;
const e = (...v: string[]) => v.map((value) => ({ value, note: "" }));
const R = (o: object = {}) => ({ action: "pass", protocol: "any", source: "any", destination: "any", port: "", log: false, enabled: true, descr: "", interface: "WireGuard", ...o });
const id = (d: string) => fw.state.rules.find((r) => r.descr === d)!.tracker;
const order = () => fw.state.rules.map((r) => r.descr);
const fails = async (m: string, u: string, b?: unknown) => { const r = await portal.owner.raw(m, url(u), b); expect(r.statusCode).toBeGreaterThanOrEqual(400); return r.json().message as string; };
beforeEach(async () => {
  const s = baseState();
  s.tunnels.push(tunnel("tun_wg0", { descr: "Staff", addresses: [{ address: "10.0.10.1", mask: 24 }] }));
  s.peers.push(peer("tun_wg0", "10.0.10.2", { descr: "Abebe" }));
  s.aliases.push({ name: "Vpn_users", type: "host", descr: "", address: ["10.0.10.2"], detail: ["Abebe"] }, { name: "Printers", type: "host", descr: "", address: ["192.168.1.9"] }, { name: "Feed", type: "urltable", descr: "", address: [] });
  s.rules.push(
    rule({ type: "pass", interface: ["WireGuard"], source: "Vpn_users", destination: "Servers", protocol: "tcp", destination_port: "WebPorts", descr: "Users web", gateway: "WAN2" }),
    rule({ type: "pass", interface: ["WireGuard"], source: "10.0.10.0/24", destination: "any", descr: "Everyone" }),
    rule({ type: "pass", interface: ["WAN"], source: "any", destination: "WAN:ip", protocol: "udp", destination_port: "51820", descr: "Let clients in" }),
    rule({ type: "block", interface: ["LAN"], source: "any", destination: "Vpn_users", descr: "LAN to users" }),
    rule({ type: "pass", interface: ["LAN"], source: "any", destination: "Printers", descr: "Printing" }),
    rule({ type: "pass", interface: ["WAN"], source: "any", destination: "LAN", protocol: "tcp", destination_port: "25", descr: "Mail" }),
  );
  fw = await startFake(s); portal = await startPortal(); ws = await portal.addWorkspace(fw);
});
afterEach(async () => { await portal.app.close(); await fw.close(); });

it("shows the existing rules and lists that involve the VPN", async () => {
  const s = await portal.state(ws);
  expect(s.rules.map((r) => [r.descr, r.locked])).toEqual([["Users web", null], ["Everyone", null], ["Let clients in", null], ["LAN to users", null]]);
  expect(Object.fromEntries(s.aliases.map((a) => [a.name, [a.vpn, !!a.locked]]))).toEqual({ Servers: [true, false], WebPorts: [true, false], Vpn_users: [true, false], Printers: [false, true], Feed: [false, true] });
  expect(s.aliases.find((a) => a.name === "Vpn_users")).toMatchObject({ entries: [{ value: "10.0.10.2", note: "Abebe" }], usedBy: ['rule "Users web" on WireGuard', 'rule "LAN to users" on LAN'] });
});

it("creates a list, puts a rule on it, and protects it while in use", async () => {
  await portal.owner.ok("POST", url("/aliases"), { name: "Offices", kind: "address", descr: "Branches", entries: [{ value: "10.1.7.0/16", note: "Head office" }, { value: "10.2.0.5", note: "" }, { value: "nas.example.com", note: "" }] });
  expect(fw.state.aliases.at(-1)).toMatchObject({ name: "Offices", type: "network", address: ["10.1.0.0/16", "10.2.0.5/32", "nas.example.com"], detail: ["Head office", "", ""] });
  expect(fw.applied.firewall).toBe(1);
  await portal.owner.ok("POST", url("/rules"), R({ destination: "Offices", descr: "To offices" }));
  expect(order().slice(1, 4)).toEqual(["Users web", "To offices", "Everyone"]);
  expect(fw.state.rules[2]).toMatchObject({ interface: ["WireGuard"], ipprotocol: "inet46", destination: "Offices" });
  expect(await fails("DELETE", "/aliases/Offices")).toMatch(/still used by rule "To offices" on WireGuard/);
  await portal.owner.ok("DELETE", url(`/rules/${id("To offices")}`));
  await portal.owner.ok("DELETE", url("/aliases/Offices"));
  expect(fw.state.aliases.some((a) => a.name === "Offices")).toBe(false);
});

it("edits an existing list and checks its entries", async () => {
  await portal.owner.ok("PATCH", url("/aliases/Vpn_users"), { entries: e("10.0.10.2", "10.0.10.128/25") });
  expect(fw.state.aliases.find((a) => a.name === "Vpn_users")).toMatchObject({ type: "network", address: ["10.0.10.2/32", "10.0.10.128/25"] });
  await portal.owner.ok("POST", url("/aliases"), { name: "Outer", kind: "address", descr: "", entries: e("Vpn_users") });
  for (const [entries, why] of [[e("Outer"), /contain itself/], [e("WebPorts"), /list of ports/], [e("nowhere"), /is not an address/], [e("0.0.0.0/0"), /every address/], [e("10.0.0.1", "10.0.0.1/32"), /twice/]] as const) expect(await fails("PATCH", "/aliases/Vpn_users", { entries })).toMatch(why);
  expect(await fails("PATCH", "/aliases/Printers", { entries: e("10.9.9.9") })).toMatch(/outside the VPN/);
  expect(await fails("PATCH", "/aliases/Feed", { descr: "x" })).toMatch(/web address/);
  expect(await fails("POST", "/aliases", { name: "lan", kind: "address", descr: "", entries: e("10.9.9.9") })).toMatch(/interface/);
  expect((await portal.owner.ok("PATCH", url("/aliases/Servers"), { entries: e("10.20.0.0/24", "fd00::/64") })).warnings.join()).toMatch(/covers only IPv4/);
});

it("edits an existing rule in place and keeps what it cannot show", async () => {
  const t = id("Users web");
  await portal.owner.ok("PATCH", url(`/rules/${t}`), { port: "", descr: "Users any port" });
  expect(fw.state.rules.find((r) => r.tracker === t)).toMatchObject({ protocol: "tcp", destination_port: null, gateway: "WAN2", source: "Vpn_users", descr: "Users any port" });
  await portal.owner.ok("PATCH", url(`/rules/${t}`), { port: "443" });
  await portal.owner.ok("PATCH", url(`/rules/${t}`), { protocol: "icmp", enabled: false });
  expect(fw.state.rules.find((r) => r.tracker === t)).toMatchObject({ protocol: "icmp", destination_port: null, disabled: true });
  expect(await fails("PATCH", `/rules/${t}`, { destination: "Nowhere" })).toMatch(/no address list or interface/);
  expect(await fails("PATCH", `/rules/${t}`, { source: "fd00::1", destination: "10.0.0.1" })).toMatch(/both be IPv4/);
  expect(await fails("PATCH", `/rules/${id("Mail")}`, { enabled: false })).toMatch(/no longer exists among/);
  expect(await fails("POST", "/rules", R({ interface: "lan", destination: "Printers" }))).toMatch(/does not involve the VPN/);
});

it("moves a rule up, down and to the end", async () => {
  const t = id("Everyone");
  await portal.owner.ok("PATCH", url(`/rules/${t}`), { before: id("Users web") });
  expect(order().slice(1, 3)).toEqual(["Everyone", "Users web"]);
  await portal.owner.ok("POST", url("/rules"), R({ descr: "End", before: null }));
  await portal.owner.ok("PATCH", url(`/rules/${t}`), { before: id("End") });
  expect(order().slice(-2)).toEqual(["Everyone", "End"]);
  await portal.owner.ok("PATCH", url(`/rules/${id("Users web")}`), { before: null });
  expect(order().at(-1)).toBe("Users web");
});

it("leaves peer rules to the peer, and does not hand out an address a list still has", async () => {
  const pk = enc(fw.state.peers[0]!.publickey);
  await portal.owner.ok("PUT", url(`/peers/${pk}/rules`), [spec()]);
  const mine = fw.state.rules.find((r) => /wgp:/.test(r.descr))!.tracker;
  expect(await fails("DELETE", `/rules/${mine}`)).toMatch(/belongs to a peer/);
  expect((await portal.owner.ok("DELETE", url(`/peers/${pk}`))).warnings.join()).toMatch(/Vpn_users still contains/);
  expect((await portal.owner.ok("POST", url("/peers"), { name: "New", tunnel: "tun_wg0", rules: [] })).allowedIps).toEqual(["10.0.10.3/32"]);
});
