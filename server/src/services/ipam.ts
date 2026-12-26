import { AppError } from "../errors.ts";
import type { FwConfig, FwTunnel } from "../backend/types.ts";
import { hostsIn } from "./aliases.ts";
import { bits, canonical, contains, formatIp, isHost, network, overlaps, parseCidr, size, type Cidr } from "../../../shared/ip.ts";

/** Assigned tunnels take their addresses from the pfSense interface; pfSense ignores the tunnel's own list. */
export function assignedInterface(cfg: FwConfig, tunnel: string) { return cfg.interfaces.find((i) => i.device === tunnel) ?? null; }
export function tunnelAddresses(cfg: FwConfig, t: FwTunnel): string[] {
  const i = assignedInterface(cfg, t.name);
  return i ? i.addresses : t.addresses;
}
export function subnets(cfg: FwConfig, t: FwTunnel): Cidr[] {
  return tunnelAddresses(cfg, t).map(parseCidr).filter((c): c is Cidr => c !== null);
}

/** Addresses that must not be handed out although no peer has them. */
export function reservedAddresses(cfg: FwConfig, t: FwTunnel): { address: string; reason: string }[] {
  const nets = subnets(cfg, t);
  const out = nets.map((n) => ({ address: formatIp(n.family, n.value), reason: "This tunnel's own address" }));
  const peers = cfg.peers.flatMap((p) => p.allowedIps.map(parseCidr)).filter((c): c is Cidr => c !== null);
  const named = [
    ...cfg.rules.map((r) => ({ src: parseCidr(r.source.replace(/^!/, "")), reason: `Still used by the firewall rule "${r.descr || r.tracker}"` })),
    ...cfg.aliases.flatMap((a) => hostsIn(a).map((src) => ({ src, reason: `Still in the address list ${a.name}` }))),
  ];
  for (const { src, reason } of named) {
    if (!src || !isHost(src) || !nets.some((n) => contains(n, src))) continue;
    const address = formatIp(src.family, src.value);
    // A new peer here would silently inherit whatever the old rule or list allows.
    if (!peers.some((p) => p.prefix > 0 && contains(p, src)) && !out.some((o) => o.address === address)) out.push({ address, reason });
  }
  return out;
}

export function nextFree(cfg: FwConfig, t: FwTunnel, family: 4 | 6): string | null {
  const net = subnets(cfg, t).find((n) => n.family === family);
  if (!net) return null;
  const taken = [
    ...cfg.peers.flatMap((p) => p.allowedIps.map(parseCidr)),
    ...reservedAddresses(cfg, t).map((r) => parseCidr(r.address)),
  ].filter((c): c is Cidr => c !== null && c.family === family && c.prefix > 0 && overlaps(c, net) && c.prefix >= net.prefix)
    .map((c) => [network(c), network(c) + size(c) - 1n] as const).sort((a, b) => (a[0] < b[0] ? -1 : 1));
  const lo = network(net), hi = lo + size(net) - 1n;
  const usesEnds = bits(family) - net.prefix <= 1;
  let at = usesEnds ? lo : lo + 1n;
  for (const [a, b] of taken) { if (at < a) break; if (b >= at) at = b + 1n; }
  const last = usesEnds || family === 6 ? hi : hi - 1n;
  return at > last ? null : `${formatIp(family, at)}/${bits(family)}`;
}

export function allocate(cfg: FwConfig, t: FwTunnel): string[] {
  const families = [...new Set(subnets(cfg, t).map((n) => n.family))];
  if (!families.length) throw new AppError("bad_request", `Tunnel ${t.name} has no address, so there is no range to pick from. Give the tunnel an address first, or enter the peer's address yourself.`);
  return families.map((f) => {
    const a = nextFree(cfg, t, f);
    if (!a) throw new AppError("conflict", `There are no free IPv${f} addresses left in ${t.name}.`);
    return a;
  });
}

/** Throws when an address belongs to the tunnel, another peer on it, or a leftover rule. */
export function assertAvailable(cfg: FwConfig, t: FwTunnel, wanted: string[], self?: string) {
  const reserved = reservedAddresses(cfg, t);
  for (const w of wanted) {
    const c = parseCidr(w);
    if (!c) throw new AppError("bad_request", `"${w}" is not a valid address.`);
    const res = reserved.find((r) => contains(c, parseCidr(r.address)!) && c.prefix > 0);
    if (res) throw new AppError("conflict", `${res.address} cannot be used. ${res.reason}.`);
    for (const p of cfg.peers) {
      if (p.publicKey === self || p.tunnel !== t.name) continue;
      const hit = p.allowedIps.map(parseCidr).find((o) => o && (canonical(o) === canonical(c) || (isHost(o) && isHost(c) && overlaps(o, c))));
      if (hit) throw new AppError("conflict", `${w} is already used by "${p.descr || p.publicKey}".`);
    }
  }
}
