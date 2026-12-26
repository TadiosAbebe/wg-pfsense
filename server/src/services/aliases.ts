import type { FwAlias, FwConfig } from "../backend/types.ts";
import { canonical, contains, isHost, overlaps, parseCidr, type Cidr } from "../../../shared/ip.ts";

export const findAlias = (cfg: FwConfig, name: string) => cfg.aliases.find((a) => a.name === name);

/** The alias and everything nested in it. Safe against loops. */
export function closure(cfg: FwConfig, name: string, seen = new Set<string>()): Set<string> {
  const a = findAlias(cfg, name);
  if (!a || seen.has(name)) return seen;
  seen.add(name);
  for (const e of a.entries) closure(cfg, e.value, seen);
  return seen;
}

/** Addresses in an alias, nested ones included. `complete` is false when some are only known to pfSense, such as host names. */
export function resolve(cfg: FwConfig, name: string): { cidrs: Cidr[]; complete: boolean } {
  const cidrs: Cidr[] = [];
  let complete = true;
  for (const n of closure(cfg, name)) {
    const a = findAlias(cfg, n)!;
    if (a.type !== "host" && a.type !== "network") complete = false;
    for (const e of a.entries) {
      const c = parseCidr(e.value);
      if (c) cidrs.push(c); else if (!findAlias(cfg, e.value)) complete = false;
    }
  }
  return { cidrs, complete };
}

export function aliasCovers(cfg: FwConfig, name: string, c: Cidr): "yes" | "maybe" | "no" {
  const r = resolve(cfg, name);
  return r.cidrs.some((x) => contains(x, c)) ? "yes" : !r.complete || r.cidrs.some((x) => overlaps(x, c)) ? "maybe" : "no";
}

/** Address lists that name one of these peer addresses directly. */
export function listsNaming(cfg: FwConfig, allowedIps: string[]): FwAlias[] {
  const mine = new Set(allowedIps.map(parseCidr).filter((c) => c !== null && c.prefix > 0).map((c) => canonical(c!)));
  return cfg.aliases.filter((a) => a.type !== "port" && a.entries.some((e) => { const c = parseCidr(e.value); return c && mine.has(canonical(c)); }));
}
export const hostsIn = (a: FwAlias) => (a.type === "port" ? [] : a.entries.map((e) => parseCidr(e.value)).filter((c): c is Cidr => c !== null && isHost(c)));
