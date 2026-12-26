/** Minimal IPv4/IPv6 arithmetic on BigInt, shared by the server and the address map. */
export interface Cidr { family: 4 | 6; value: bigint; prefix: number }

function parse4(s: string): bigint | null {
  const p = s.split(".");
  if (p.length !== 4) return null;
  let v = 0n;
  for (const o of p) {
    if (!/^(0|[1-9]\d{0,2})$/.test(o) || Number(o) > 255) return null;
    v = (v << 8n) | BigInt(o);
  }
  return v;
}

function parse6(s: string): bigint | null {
  if (!/^[0-9a-fA-F:.]+$/.test(s)) return null;
  let str = s;
  const lastColon = str.lastIndexOf(":");
  if (str.includes(".")) {
    const v4 = parse4(str.slice(lastColon + 1));
    if (v4 === null) return null;
    str = `${str.slice(0, lastColon + 1)}${(v4 >> 16n).toString(16)}:${(v4 & 0xffffn).toString(16)}`;
  }
  const halves = str.split("::");
  if (halves.length > 2) return null;
  const words = (h: string) => (h === "" ? [] : h.split(":"));
  const head = words(halves[0]!);
  const tail = halves.length === 2 ? words(halves[1]!) : [];
  const missing = 8 - head.length - tail.length;
  if (halves.length === 1 ? missing !== 0 : missing < 1) return null;
  let v = 0n;
  for (const w of [...head, ...Array<string>(missing).fill("0"), ...tail]) {
    if (!/^[0-9a-fA-F]{1,4}$/.test(w)) return null;
    v = (v << 16n) | BigInt(`0x${w}`);
  }
  return v;
}

export function parseIp(s: string): { family: 4 | 6; value: bigint } | null {
  const v4 = parse4(s);
  if (v4 !== null) return { family: 4, value: v4 };
  if (!s.includes(":")) return null;
  const v6 = parse6(s);
  return v6 === null ? null : { family: 6, value: v6 };
}

/** Accepts "10.0.0.1" (treated as a host) or "10.0.0.1/24". Host bits are kept. */
export function parseCidr(s: string): Cidr | null {
  const [addr, pfx, extra] = s.trim().split("/");
  if (!addr || extra !== undefined) return null;
  const ip = parseIp(addr);
  if (!ip) return null;
  const max = ip.family === 4 ? 32 : 128;
  if (pfx !== undefined && !/^\d{1,3}$/.test(pfx)) return null;
  const prefix = pfx === undefined ? max : Number(pfx);
  return prefix > max ? null : { ...ip, prefix };
}

export const bits = (family: 4 | 6) => (family === 4 ? 32 : 128);
export const size = (c: Cidr) => 1n << BigInt(bits(c.family) - c.prefix);
export const network = (c: Cidr) => c.value & ~(size(c) - 1n);
export const isHost = (c: Cidr) => c.prefix === bits(c.family);

export function formatIp(family: 4 | 6, v: bigint): string {
  if (family === 4) return [24n, 16n, 8n, 0n].map((s) => ((v >> s) & 255n).toString()).join(".");
  const w = Array.from({ length: 8 }, (_, i) => ((v >> BigInt(112 - i * 16)) & 0xffffn).toString(16));
  let best = -1, len = 1;
  for (let i = 0; i < 8; i++) {
    let j = i;
    while (j < 8 && w[j] === "0") j++;
    if (j - i > len) { best = i; len = j - i; }
  }
  return best < 0 ? w.join(":") : `${w.slice(0, best).join(":")}::${w.slice(best + len).join(":")}`;
}

export const formatCidr = (c: Cidr) => `${formatIp(c.family, c.value)}/${c.prefix}`;
/** Canonical form: host bits cleared, always with a prefix. */
export const canonical = (c: Cidr) => `${formatIp(c.family, network(c))}/${c.prefix}`;

export function contains(outer: Cidr, inner: Cidr): boolean {
  return outer.family === inner.family && inner.prefix >= outer.prefix
    && network({ ...inner, prefix: outer.prefix }) === network(outer);
}
export const overlaps = (a: Cidr, b: Cidr) => contains(a, b) || contains(b, a);
