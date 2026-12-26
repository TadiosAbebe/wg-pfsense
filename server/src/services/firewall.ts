import { AppError } from "../errors.ts";
import type { FwAlias, FwConfig, FwRule, NewRule } from "../backend/types.ts";
import type { EditAlias, EditRule, NewAlias, NewRuleInput } from "../../../shared/schemas.ts";
import * as S from "../../../shared/schemas.ts";
import type { AliasView } from "../../../shared/types.ts";
import { canonical, formatCidr, formatIp, isHost, overlaps, parseCidr } from "../../../shared/ip.ts";
import { closure, findAlias, resolve } from "./aliases.ts";
import { subnets } from "./ipam.ts";
import { catchesAll, hasPorts, markerId, markerOf, WG_GROUP } from "./rules.ts";
import { wanKey } from "./tunnels.ts";
import type { Workspace } from "./workspaces.ts";

const NOT_CONFIRMED = "The change is saved on pfSense, but pfSense has not confirmed that it is active yet.";
const bare = (s: string) => s.replace(/^!/, "").replace(/:ip$/, "");

// ---- what belongs to the VPN ----

function vpnNetworks(cfg: FwConfig) {
  return [...cfg.tunnels.flatMap((t) => subnets(cfg, t)), ...cfg.peers.flatMap((p) => p.allowedIps.map(parseCidr))].filter((c) => c !== null && c.prefix > 0).map((c) => c!);
}
function portMatches(cfg: FwConfig, spec: string, port: number): boolean {
  const m = /^(\d+)(?:[:-](\d+))?$/.exec(spec);
  if (m) return port >= Number(m[1]) && port <= Number(m[2] ?? m[1]);
  return [...closure(cfg, spec)].some((n) => findAlias(cfg, n)!.entries.some((e) => /^\d/.test(e.value) && portMatches(cfg, e.value, port)));
}

type RuleShape = Pick<FwRule, "interfaces" | "source" | "destination" | "destinationPort" | "protocol" | "descr">;
/** True for rules on a tunnel's interface, rules that name VPN addresses, and rules that let clients connect. */
export function vpnRuleTest(cfg: FwConfig): (r: RuleShape) => boolean {
  const nets = vpnNetworks(cfg), assigned = new Set(cfg.interfaces.filter((i) => cfg.tunnels.some((t) => t.name === i.device)).map((i) => i.id));
  const ours = new Set([WG_GROUP, "any", ...assigned]);
  const names = (value: string) => {
    const v = bare(value), c = parseCidr(v);
    if (c) return c.prefix > 0 && nets.some((n) => overlaps(n, c));
    return assigned.has(v) || (!!findAlias(cfg, v) && resolve(cfg, v).cidrs.some((x) => nets.some((n) => overlaps(n, x))));
  };
  return (r) => markerOf(r) !== null || r.interfaces.some((i) => ours.has(i)) || names(r.source) || names(r.destination)
    || (!!r.destinationPort && !!r.protocol?.includes("udp") && cfg.tunnels.some((t) => portMatches(cfg, r.destinationPort!, t.listenPort)));
}

/** Why a rule cannot be edited as a firewall rule, or null when it can. */
export function ruleLocked(cfg: FwConfig, r: FwRule): string | null {
  const m = markerOf(r);
  if (m && cfg.peers.some((p) => markerId(p.publicKey) === m)) return "This rule belongs to a peer. Change it under the peer's access.";
  if (m && cfg.tunnels.some((t) => markerId(wanKey(t.name)) === m)) return "This rule belongs to a tunnel. Change it in the tunnel's settings.";
  if (r.extras.includes("linked NAT rule")) return "pfSense keeps this rule in step with a NAT rule. Change the NAT rule in pfSense.";
  if (!r.tracker) return "This rule has no tracking ID. Save it once in pfSense to edit it here.";
  return null;
}

const usesIn = (r: FwRule) => [bare(r.source), bare(r.destination), r.sourcePort, r.destinationPort].filter((x): x is string => !!x);
const ruleLabel = (cfg: FwConfig, r: FwRule) =>
  `rule "${r.descr.replace(/ ?\[wgp:[^\]]+\]$/, "") || r.tracker}" on ${r.interfaces.map((i) => cfg.interfaces.find((x) => x.id === i)?.descr ?? i).join(", ")}`;

export function aliasViews(cfg: FwConfig): AliasView[] {
  const isVpn = vpnRuleTest(cfg), nets = vpnNetworks(cfg);
  const inVpnRules = new Set(cfg.rules.filter(isVpn).flatMap(usesIn).flatMap((n) => [...closure(cfg, n)]));
  return cfg.aliases.map((a) => {
    const usedBy = [...cfg.rules.filter((r) => usesIn(r).includes(a.name)).map((r) => ruleLabel(cfg, r)), ...cfg.aliases.filter((x) => x.entries.some((e) => e.value === a.name)).map((x) => `list ${x.name}`)];
    const vpn = inVpnRules.has(a.name) || (a.type !== "port" && resolve(cfg, a.name).cidrs.some((c) => nets.some((n) => overlaps(c, n))));
    const locked = !["host", "network", "port"].includes(a.type) ? "pfSense fills this list from a web address. Change it in pfSense."
      : !vpn && usedBy.length ? "Only rules outside the VPN use this list. Change it in pfSense." : null;
    return { ...a, usedBy, vpn, locked };
  });
}

// ---- changes ----

const bad = (m: string) => new AppError("bad_request", m);

function entriesFor(cfg: FwConfig, name: string, kind: "address" | "port", input: NewAlias["entries"], keepNetwork: boolean): Pick<FwAlias, "type" | "entries"> {
  const nested = (v: string) => {
    const a = findAlias(cfg, v);
    if (!a && v !== name) return false;
    if (v === name || closure(cfg, v).has(name)) throw bad(`${v} cannot be in this list, because the list would contain itself.`);
    if ((a!.type === "port") !== (kind === "port")) throw bad(`${v} is a list of ${a!.type === "port" ? "ports" : "addresses"}, so it cannot go in a list of ${kind === "port" ? "ports" : "addresses"}.`);
    return true;
  };
  const rows = input.map((e) => {
    if (kind === "port") {
      const value = e.value.replace("-", ":");
      if (!(/^\d/.test(value) ? S.portSpec.safeParse(value).success : nested(value))) throw bad(`"${e.value}" is not a port, a range such as 8000:8100, or a port list.`);
      return { value, note: e.note, cidr: null };
    }
    const cidr = parseCidr(e.value);
    if (cidr?.prefix === 0) throw bad(`${e.value} covers every address. Use "any" in the rule instead of a list.`);
    if (!cidr && !nested(e.value) && !(e.value.includes(".") && S.host.safeParse(e.value).success)) throw bad(`"${e.value}" is not an address, a network such as 10.1.0.0/16, a full host name, or an existing list.`);
    return { value: e.value, note: e.note, cidr };
  });
  // pfSense wants plain addresses in a host alias and a prefix on everything in a network alias.
  const type = kind === "port" ? "port" : keepNetwork || rows.some((r) => r.cidr && !isHost(r.cidr)) ? "network" : "host";
  const entries = rows.map(({ value, note, cidr: c }) => ({ value: !c ? value : type === "host" ? formatIp(c.family, c.value) : isHost(c) ? formatCidr(c) : canonical(c), note }));
  const twice = entries.find((e, i) => entries.findIndex((x) => x.value === e.value) !== i);
  if (twice) throw bad(`${twice.value} is in the list twice.`);
  return { type, entries };
}

/** An IPv4-only rule silently ignores IPv6 entries, and the other way round. */
function familyWarnings(cfg: FwConfig, name: string): string[] {
  return cfg.rules.filter((r) => [bare(r.source), bare(r.destination)].some((v) => closure(cfg, v).has(name))
    && resolve(cfg, name).cidrs.some((c) => r.ipprotocol === (c.family === 6 ? "inet" : "inet6")))
    .map((r) => `The ${ruleLabel(cfg, r)} covers only ${r.ipprotocol === "inet" ? "IPv4" : "IPv6"}, so it ignores the other addresses in ${name}.`);
}

function checkAddress(cfg: FwConfig, value: string) {
  const v = value.replace(/^!/, ""), a = findAlias(cfg, v);
  if (a?.type === "port") throw bad(`${v} is a list of ports, so it cannot be used as an address.`);
  if (!a && v !== "any" && v !== "(self)" && !parseCidr(v) && !cfg.interfaces.some((i) => i.id === bare(v))) throw bad(`There is no address list or interface called ${v} on this firewall.`);
}
function checkPort(cfg: FwConfig, port: string) {
  if (port && !/^\d/.test(port) && findAlias(cfg, port)?.type !== "port") throw bad(`There is no port list called ${port} on this firewall.`);
}
/** Written-out addresses decide the IP version. Lists do not, because their contents can change later. */
function ipVersion(source: string, destination: string): NewRule["ipprotocol"] | null {
  const f = new Set([source, destination].map((s) => parseCidr(s.replace(/^!/, ""))?.family).filter((x) => x !== undefined));
  if (f.size > 1) throw bad("From and To must both be IPv4 or both be IPv6.");
  return f.has(4) ? "inet" : f.has(6) ? "inet6" : null;
}

export class Firewall {
  private aliasFor(cfg: FwConfig, name: string) {
    const a = aliasViews(cfg).find((x) => x.name === name);
    if (!a) throw new AppError("not_found", `The list ${name} no longer exists on the firewall.`);
    if (a.locked) throw new AppError("conflict", a.locked);
    return a;
  }
  private ruleFor(cfg: FwConfig, tracker: number) {
    const r = cfg.rules.find((x) => x.tracker === tracker);
    if (!r || !vpnRuleTest(cfg)(r)) throw new AppError("not_found", "This rule no longer exists among the VPN's rules on the firewall.");
    const why = ruleLocked(cfg, r);
    if (why) throw new AppError("conflict", why);
    return r;
  }

  createAlias(ws: Workspace, i: NewAlias) {
    return ws.write(async (be, cfg) => {
      const n = i.name.toLowerCase();
      if (cfg.aliases.some((a) => a.name.toLowerCase() === n)) throw new AppError("conflict", `This firewall already has a list called ${i.name}.`);
      if (["any", WG_GROUP.toLowerCase()].includes(n) || cfg.interfaces.some((x) => [x.id, x.descr, x.device].some((y) => y.toLowerCase() === n))) throw new AppError("conflict", `${i.name} is already the name of an interface. Pick another name.`);
      await be.createAlias({ name: i.name, descr: i.descr, ...entriesFor(cfg, i.name, i.kind, i.entries, false) });
      return { warnings: await be.applyFirewall() ? [] : [NOT_CONFIRMED] };
    });
  }

  updateAlias(ws: Workspace, name: string, p: EditAlias) {
    return ws.write(async (be, cfg) => {
      const a = this.aliasFor(cfg, name);
      const next = p.entries && entriesFor(cfg, name, a.type === "port" ? "port" : "address", p.entries, a.type === "network");
      await be.updateAlias(name, { ...(p.descr !== undefined && { descr: p.descr }), ...next });
      const warnings = await be.applyFirewall() ? [] : [NOT_CONFIRMED];
      if (next) warnings.push(...familyWarnings({ ...cfg, aliases: cfg.aliases.map((x) => (x.name === name ? { ...x, ...next } : x)) }, name));
      return { warnings };
    });
  }

  removeAlias(ws: Workspace, name: string) {
    return ws.write(async (be, cfg) => {
      const a = this.aliasFor(cfg, name);
      if (a.usedBy.length) throw new AppError("conflict", `${name} is still used by ${a.usedBy.join(", ")}. Change that first.`);
      await be.deleteAlias(name);
      return { warnings: await be.applyFirewall() ? [] : [NOT_CONFIRMED] };
    });
  }

  private place(cfg: FwConfig, before: number | null, interfaces: string[]) {
    if (before !== null && !cfg.rules.some((r) => r.tracker === before && r.interfaces.some((i) => interfaces.includes(i)))) throw new AppError("not_found", "The rule to place this one before no longer exists. Pick the position again.");
    return before;
  }

  createRule(ws: Workspace, i: NewRuleInput) {
    return ws.write(async (be, cfg) => {
      if (!cfg.interfaces.some((x) => x.id === i.interface) && !(i.interface === WG_GROUP && cfg.settings.interfaceGroup !== "none")) throw bad("That interface does not exist on this firewall.");
      checkAddress(cfg, i.source); checkAddress(cfg, i.destination); checkPort(cfg, i.port);
      const rule: NewRule = {
        type: i.action, interfaces: [i.interface], ipprotocol: ipVersion(i.source, i.destination) ?? "inet46", protocol: i.protocol === "any" ? null : i.protocol,
        source: i.source, destination: i.destination, destinationPort: i.port || null, descr: i.descr, disabled: !i.enabled, log: i.log,
      };
      if (!vpnRuleTest(cfg)(rule)) throw bad("This rule does not involve the VPN: it is not on a tunnel's interface and names no VPN address. Add it in pfSense instead.");
      const auto = () => cfg.rules.find((r) => !r.floating && !r.disabled && markerOf(r) === null && r.interfaces.includes(i.interface) && catchesAll(r))?.tracker ?? null;
      const tracker = await be.createRule(rule, i.before === undefined ? auto() : this.place(cfg, i.before, rule.interfaces));
      return { tracker, warnings: await be.applyFirewall() ? [] : [NOT_CONFIRMED] };
    });
  }

  /** Changes only the given fields, so options set in pfSense (gateway, schedule and so on) stay as they are. */
  updateRule(ws: Workspace, tracker: number, p: EditRule) {
    return ws.write(async (be, cfg) => {
      const r = this.ruleFor(cfg, tracker);
      if (p.source !== undefined) checkAddress(cfg, p.source);
      if (p.destination !== undefined) checkAddress(cfg, p.destination);
      if (p.port !== undefined) checkPort(cfg, p.port);
      const protocol = p.protocol === undefined ? r.protocol : p.protocol === "any" ? null : p.protocol;
      const tied = r.extras.filter((x) => ["source port", "TCP flags", "ICMP types"].includes(x));
      if (protocol !== r.protocol && tied.length) throw new AppError("conflict", `This rule also sets ${tied.join(" and ")} in pfSense, which depends on the protocol. Change the protocol there.`);
      const port = !hasPorts(protocol) ? null : p.port === undefined ? r.destinationPort : p.port || null;
      if (p.port && !hasPorts(protocol)) throw bad("Ports need TCP or UDP.");
      const moved = p.source !== undefined || p.destination !== undefined;
      const source = p.source ?? r.source, destination = p.destination ?? r.destination;
      const patch: Partial<NewRule> = {
        ...(p.action !== undefined && { type: p.action }), ...(p.source !== undefined && { source }), ...(p.destination !== undefined && { destination }),
        ...(moved && { ipprotocol: ipVersion(source, destination) ?? r.ipprotocol }), ...(protocol !== r.protocol && { protocol }), ...(port !== r.destinationPort && { destinationPort: port }),
        ...(p.descr !== undefined && { descr: p.descr }), ...(p.enabled !== undefined && { disabled: !p.enabled }), ...(p.log !== undefined && { log: p.log }),
      };
      if (!vpnRuleTest(cfg)({ ...r, ...patch })) throw bad("After this change the rule would no longer involve the VPN, and the portal could not show it. Change it in pfSense instead.");
      if (p.before === tracker) throw bad("A rule cannot be placed before itself.");
      await be.updateRule(tracker, patch, p.before === undefined ? undefined : { before: this.place(cfg, p.before, r.interfaces) });
      return { warnings: await be.applyFirewall() ? [] : [NOT_CONFIRMED] };
    });
  }

  removeRule(ws: Workspace, tracker: number) {
    return ws.write(async (be, cfg) => {
      this.ruleFor(cfg, tracker);
      await be.deleteRule(tracker);
      return { warnings: await be.applyFirewall() ? [] : [NOT_CONFIRMED] };
    });
  }
}
