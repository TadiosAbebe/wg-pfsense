import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

let made: { key: string; cert: string } | null = null;
/** A throwaway self-signed certificate, like the one a new pfSense install uses. */
export function testCert() {
  if (made) return made;
  const d = mkdtempSync(join(tmpdir(), "wgp-cert-"));
  try {
    execFileSync("openssl", ["req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes", "-days", "30", "-subj", "/CN=pfSense test",
      "-addext", "subjectAltName=IP:127.0.0.1,DNS:localhost", "-keyout", join(d, "k"), "-out", join(d, "c")], { stdio: "ignore" });
    return made = { key: readFileSync(join(d, "k"), "utf8"), cert: readFileSync(join(d, "c"), "utf8") };
  } finally { rmSync(d, { recursive: true }); }
}
