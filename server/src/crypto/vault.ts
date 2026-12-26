import { createCipheriv, createDecipheriv, randomBytes } from "node:crypto";
import { readFileSync } from "node:fs";

/** AES-256-GCM. `context` is authenticated, so a value cannot be moved to another row or field. */
export class Vault {
  constructor(private readonly key: Buffer) {
    if (key.length !== 32) throw new Error("The master key must be 32 bytes, base64 encoded.");
  }

  static fromEnv(env: NodeJS.ProcessEnv): Vault {
    const raw = env.MASTER_KEY_FILE ? readFileSync(env.MASTER_KEY_FILE, "utf8").trim() : env.MASTER_KEY?.trim();
    if (!raw) throw new Error("Set MASTER_KEY or MASTER_KEY_FILE. Generate one with: openssl rand -base64 32");
    return new Vault(Buffer.from(raw, "base64"));
  }

  seal(plain: string, context: string): string {
    const iv = randomBytes(12);
    const c = createCipheriv("aes-256-gcm", this.key, iv);
    c.setAAD(Buffer.from(context));
    const body = Buffer.concat([c.update(plain, "utf8"), c.final()]);
    return `v1.${Buffer.concat([iv, c.getAuthTag(), body]).toString("base64")}`;
  }

  open(sealed: string, context: string): string {
    if (!sealed.startsWith("v1.")) throw new Error("Unknown secret format");
    const b = Buffer.from(sealed.slice(3), "base64");
    const d = createDecipheriv("aes-256-gcm", this.key, b.subarray(0, 12));
    d.setAAD(Buffer.from(context));
    d.setAuthTag(b.subarray(12, 28));
    return Buffer.concat([d.update(b.subarray(28)), d.final()]).toString("utf8");
  }
}
