import { createHash } from "node:crypto";
import { AppError } from "../errors.ts";
import type { FirewallBackend, FwConfig, FwPeer, FwRule, NewRule } from "../backend/types.ts";
import type { RuleSpec } from "../../../shared/types.ts";
import { canonical, contains, formatIp, isHost, parseCidr } from "../../../shared/ip.ts";
import { aliasCovers, findAlias } from "./aliases.ts";
import { assignedInterface } from "./ipam.ts";

/** pfSense's built-in interface group for WireGuard tunnels. */
export const WG_GROUP = "WireGuard";
const MARK = / ?\[wgp:([A-Za-z0-9_-]{12})\]$/;

export const markerId = (key: string) => createHash("sha256").update(key).digest("base64url").slice(0, 12);
export const markerOf = (r: { descr: string }) => MARK.exec(r.descr)?.[1] ?? null;
export const withMarker = (descr: string, key: string) => `${descr.replace(MARK, "")} [wgp:${markerId(key)}]`.trim();
export const rulesOf = (cfg: FwConfig, key: string) => cfg.rules.filter((r) => markerOf(r) === markerId(key));

export function ruleTarget(cfg: FwConfig, tunnel: string | null): string | null {
  if (!tunnel) return null;
  const i = assignedInterface(cfg, tunnel);
  if (i) return i.id;
  return cfg.settings.interfaceGroup === "none" ? null : WG_GROUP;
}

const label = (peer: string, own: string) => (own ? `${peer}: ${own}` : peer);
function ownLabel(peer: string, descr: string) {
  const d = descr.replace(MARK, "");
  return d === peer ? "" : d.startsWith(`${peer}: `) ? d.slice(peer.length + 2) : d;
}

/** pfSense rules take a single source, so one line becomes one rule per address of the peer. */
export function expand(spec: RuleSpec, peer: Pick<FwPeer, "publicKey" | "descr" | "allowedIps">, iface: string): NewRule[] {
  const dest = parseCidr(spec.destination.replace(/^!/, ""));
  return peer.allowedIps.map(parseCidr).filter((c) => c !== null && c.prefix > 0 && (!dest || dest.family === c.family)).map((c) => ({
    type: spec.action, interfaces: [iface], ipprotocol: c!.family === 4 ? "inet" as const : "inet6" as const,
    protocol: spec.protocol === "any" ? null : spec.protocol,
    source: isHost(c!) ? formatIp(c!.family, c!.value) : canonical(c!),
    destination: spec.destination, destinationPort: spec.port || null,
    descr: withMarker(label(peer.descr, spec.descr), peer.publicKey), disabled: false, log: spec.log,
  }));
}

function toSpec(r: FwRule, peerName: string): RuleSpec {
  return {
    action: r.type, protocol: (r.protocol ?? "any") as RuleSpec["protocol"], destination: r.destination, port: r.destinationPort ?? "",
    log: r.log, descr: ownLabel(peerName, r.descr),
  };
}

export function collapse(rules: FwRule[], peerName: string): RuleSpec[] {
  const out: { spec: RuleSpec; key: string; sources: Set<string> }[] = [];
  for (const r of rules) {
    const spec = toSpec(r, peerName), key = JSON.stringify(spec), last = out.at(-1);
    if (last && last.key === key && !last.sources.has(r.source)) last.sources.add(r.source);
    else out.push({ spec, key, sources: new Set([r.source]) });
  }
  return out.map((o) => o.spec);
}

const KNOWN_PROTOCOLS = [null, "tcp", "udp", "tcp/udp", "icmp"];
export function lockedReason(rules: FwRule[]): string | null {
  for (const r of rules) {
    if (r.extras.length) return `One of this peer's rules uses ${r.extras.join(", ")}, which was set in pfSense. Edit its access list there.`;
    if (r.disabled) return "One of this peer's rules is turned off in pfSense. Edit its access list there.";
    if (!KNOWN_PROTOCOLS.includes(r.protocol)) return `One of this peer's rules uses the ${r.protocol} protocol. Edit its access list in pfSense.`;
  }
  return null;
}

type Match = "yes" | "maybe" | "no";
function coversSource(cfg: FwConfig, r: FwRule, addr: string): Match {
  const c = parseCidr(addr);
  if (!c) return "no";
  if ((r.ipprotocol === "inet" && c.family === 6) || (r.ipprotocol === "inet6" && c.family === 4)) return "no";
  if (r.sourcePort) return "maybe";
  if (r.source === "any") return "yes";
  if (r.source.startsWith("!")) return "maybe";
  const net = parseCidr(r.source);
  if (net) return contains(net, c) ? "yes" : "no";
  const i = cfg.interfaces.find((x) => x.id === r.source);
  if (i) return i.addresses.some((a) => { const n = parseCidr(a); return n && contains(n, c); }) ? "yes" : "no";
  return findAlias(cfg, r.source) ? aliasCovers(cfg, r.source, c) : "maybe";
}
export const hasPorts = (protocol: string | null) => ["tcp", "udp", "tcp/udp"].includes(protocol ?? "");
export const catchesAll = (r: FwRule) => !r.protocol && r.destination === "any" && !r.destinationPort;

/** Rules in the order pf checks them for this tunnel: floating quick, then the group, then the interface. */
function evaluationOrder(cfg: FwConfig, tunnel: string): FwRule[] {
  const own = ruleTarget(cfg, tunnel);
  const inGroup = cfg.settings.interfaceGroup === "all" || (cfg.settings.interfaceGroup === "unassigned" && own === WG_GROUP);
  const live = cfg.rules.filter((r) => !r.disabled);
  const on = (r: FwRule, i: string) => r.interfaces.includes(i);
  return [
    ...live.filter((r) => r.floating && r.quick && (on(r, "any") || (own && on(r, own)) || (inGroup && on(r, WG_GROUP)))),
    ...(inGroup ? live.filter((r) => !r.floating && on(r, WG_GROUP)) : []),
    ...(own && own !== WG_GROUP ? live.filter((r) => !r.floating && on(r, own)) : []),
  ];
}

const nameOf = (r: FwRule) => `"${r.descr.replace(MARK, "") || `rule ${r.tracker}`}"`;

export interface AccessAnalysis { warnings: string[]; openBy: string | null }
export function analyse(cfg: FwConfig, peer: FwPeer): AccessAnalysis {
  if (!peer.tunnel) return { warnings: [], openBy: null };
  const id = markerId(peer.publicKey), warnings = new Set<string>();
  let openBy: string | null = null;
  const order = evaluationOrder(cfg, peer.tunnel);
  const hasOwn = order.some((r) => markerOf(r) === id);
  for (const addr of peer.allowedIps.filter((a) => !a.endsWith("/0"))) {
    let seenOwn = false;
    for (const r of order) {
      if (markerOf(r) === id) {
        if (coversSource(cfg, r, addr) === "yes") { seenOwn = true; if (catchesAll(r)) break; }
        continue;
      }
      const m = coversSource(cfg, r, addr);
      if (m === "no" || !catchesAll(r)) continue;
      if (hasOwn && !seenOwn) {
        warnings.add(`${nameOf(r)} is checked first and ${m === "yes" ? "matches" : "may match"} all of this peer's traffic, so its access list ${m === "yes" ? "has" : "may have"} no effect.`);
      } else if (hasOwn && r.type === "pass") {
        warnings.add(`Traffic not on this peer's access list ${m === "yes" ? "is" : "may be"} still allowed by ${nameOf(r)}. Block everything else to close it.`);
      }
      if (r.type === "pass" && m === "yes") openBy ??= nameOf(r).slice(1, -1);
      if (m === "yes") break;
    }
  }
  return { warnings: [...warnings], openBy };
}

/**
 * New rules go directly above the first catch-all on that interface. The administrator's own specific
 * rules stay ahead of them, and nobody else's rules change order.
 */
function anchor(cfg: FwConfig, iface: string, peer: Pick<FwPeer, "allowedIps">): number | null {
  const hit = cfg.rules.find((r) => !r.floating && markerOf(r) === null && r.interfaces.includes(iface) && catchesAll(r)
    && peer.allowedIps.some((a) => coversSource(cfg, r, a) !== "no"));
  return hit?.tracker ?? null;
}

const same = (a: NewRule, r: FwRule) => a.type === r.type && a.ipprotocol === r.ipprotocol && a.protocol === r.protocol && a.source === r.source
  && a.destination === r.destination && a.destinationPort === r.destinationPort && a.log === r.log && a.descr === r.descr
  && r.interfaces.length === 1 && r.interfaces[0] === a.interfaces[0];

/** Writes the peer's access list without applying it. Returns whether anything changed and how to undo additions. */
export async function writePeerRules(be: FirewallBackend, cfg: FwConfig, peer: FwPeer, specs: RuleSpec[]): Promise<{ changed: boolean; undo: () => Promise<void> }> {
  const current = rulesOf(cfg, peer.publicKey);
  const nothing = { changed: false, undo: async () => {} };
  if (!specs.length && !current.length) return nothing;
  const locked = lockedReason(current);
  if (locked) throw new AppError("conflict", locked);
  const target = ruleTarget(cfg, peer.tunnel);
  if (!target && specs.length) {
    throw new AppError("conflict", "pfSense has no place for this tunnel's rules. Assign the tunnel to an interface, or set the WireGuard package's interface group membership to include it.");
  }
  const wanted = specs.flatMap((s) => {
    const r = expand(s, peer, target!);
    if (!r.length) throw new AppError("bad_request", `The rule for ${s.destination} does not match any address of this peer. Check that both are IPv4 or both are IPv6.`);
    return r;
  });
  if (wanted.length === current.length && wanted.every((w, i) => same(w, current[i]!))) return nothing;

  const before = target ? anchor(cfg, target, peer) : null;
  const added: number[] = [];
  const undo = async () => { for (const t of added.splice(0)) await be.deleteRule(t).catch(() => {}); };
  try { for (const w of wanted) added.push(await be.createRule(w, before)); } catch (e) { await undo(); throw e; }
  for (const r of current) await be.deleteRule(r.tracker);
  return { changed: true, undo };
}

export async function renameRules(be: FirewallBackend, cfg: FwConfig, key: string, from: string, to: string, newKey = key): Promise<boolean> {
  let changed = false;
  for (const r of rulesOf(cfg, key)) {
    const d = r.descr.replace(MARK, "");
    const next = withMarker(d === from || d.startsWith(`${from}: `) ? to + d.slice(from.length) : d, newKey);
    if (next !== r.descr) { await be.updateRuleDescr(r.tracker, next); changed = true; }
  }
  return changed;
}
