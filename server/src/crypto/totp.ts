import { createHmac, randomBytes, timingSafeEqual } from "node:crypto";

const B32 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

export function newTotpSecret(): string {
  return Array.from(randomBytes(32), (b) => B32[b & 31]).join("");
}

function decode(s: string): Buffer {
  let acc = 0, n = 0;
  const out: number[] = [];
  for (const ch of s) {
    acc = (acc << 5) | B32.indexOf(ch); n += 5;
    if (n >= 8) { n -= 8; out.push((acc >> n) & 255); acc &= (1 << n) - 1; }
  }
  return Buffer.from(out);
}

export function totpAt(secret: string, step: number): string {
  const msg = Buffer.alloc(8);
  msg.writeBigUInt64BE(BigInt(step));
  const h = createHmac("sha1", decode(secret)).update(msg).digest();
  const o = h[19]! & 15;
  return ((h.readUInt32BE(o) & 0x7fffffff) % 1_000_000).toString().padStart(6, "0");
}

/** Returns the matched time step, or null. Steps at or before `lastStep` are refused so a code works once. */
export function verifyTotp(secret: string, code: string, lastStep = 0, now = Date.now()): number | null {
  if (!/^\d{6}$/.test(code)) return null;
  const cur = Math.floor(now / 30_000);
  for (const step of [cur, cur - 1, cur + 1]) {
    if (step > lastStep && timingSafeEqual(Buffer.from(totpAt(secret, step)), Buffer.from(code))) return step;
  }
  return null;
}
