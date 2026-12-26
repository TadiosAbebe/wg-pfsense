import { createPrivateKey, createPublicKey, randomBytes } from "node:crypto";

// Fixed DER header that precedes the 32 raw bytes of an X25519 private key in PKCS#8.
const PKCS8_X25519 = Buffer.from("302e020100300506032b656e04220420", "hex");

export const isWgKey = (k: string) => /^[A-Za-z0-9+/]{42}[AEIMQUYcgkosw048]=$/.test(k);

export function generatePrivateKey(): string {
  const k = randomBytes(32);
  k[0]! &= 248;
  k[31] = (k[31]! & 127) | 64;
  return k.toString("base64");
}

export function derivePublicKey(privateKey: string): string {
  if (!isWgKey(privateKey)) throw new Error("Not a WireGuard key");
  const der = Buffer.concat([PKCS8_X25519, Buffer.from(privateKey, "base64")]);
  const pub = createPublicKey(createPrivateKey({ key: der, format: "der", type: "pkcs8" }));
  return Buffer.from(pub.export({ format: "jwk" }).x!, "base64url").toString("base64");
}

export const generatePsk = () => randomBytes(32).toString("base64");
