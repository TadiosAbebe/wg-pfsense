import { execFileSync } from "node:child_process";
import { randomBytes } from "node:crypto";
import { describe, expect, it } from "vitest";
import { redact, toCsv } from "../src/audit/index.ts";
import type { FwConfig, FwPeer, FwTunnel } from "../src/backend/types.ts";
import { totpAt, verifyTotp } from "../src/crypto/totp.ts";
import { Vault } from "../src/crypto/vault.ts";
import { derivePublicKey, generatePrivateKey, isWgKey } from "../src/crypto/wg.ts";
import { parseConf } from "../src/services/import.ts";
import { allocate, assertAvailable, nextFree } from "../src/services/ipam.ts";
import { ruleSpec, name as nameSchema } from "../../shared/schemas.ts";
import { canonical, contains, formatCidr, parseCidr } from "../../shared/ip.ts";
import { WG_TOOLS } from "./helpers.ts";

const T: FwTunnel = { name: "tun_wg0", enabled: true, descr: "Staff", listenPort: 51820, publicKey: "", mtu: 1420, addresses: ["10.0.0.1/24"] };
const p = (...allowedIps: string[]): FwPeer => ({ publicKey: allowedIps.join(), enabled: true, tunnel: "tun_wg0", descr: "p", endpoint: null, port: null, keepalive: null, allowedIps });
const cfg = (o: Partial<FwConfig> = {}): FwConfig => ({ version: "", settings: { enabled: true, interfaceGroup: "all" }, tunnels: [T], peers: [], rules: [], interfaces: [], aliases: [], ...o });

describe("keys", () => {
  it.skipIf(!WG_TOOLS)("derives the same public keys as the wg tool", () => {
    for (let i = 0; i < 20; i++) {
      const k = generatePrivateKey();
      expect(derivePublicKey(k)).toBe(execFileSync("wg", ["pubkey"], { input: k, encoding: "utf8" }).trim());
      expect(isWgKey(k)).toBe(true);
    }
  });
  it("binds secrets to their place", () => {
    const v = new Vault(randomBytes(32)), s = v.seal("secret", "peer:1:a");
    expect(v.open(s, "peer:1:a")).toBe("secret");
    expect(() => v.open(s, "peer:2:a")).toThrow();
    expect(() => new Vault(randomBytes(32)).open(s, "peer:1:a")).toThrow();
  });
  it("matches the RFC 6238 vector and refuses replays", () => {
    const secret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"; // "12345678901234567890"
    expect(totpAt(secret, Math.floor(1111111109 / 30))).toBe("081804");
    const step = verifyTotp(secret, "081804", 0, 1111111109_000)!;
    expect(step).toBe(37037036);
    expect(verifyTotp(secret, "081804", step, 1111111109_000)).toBeNull();
  });
});

describe("addresses", () => {
  it("parses and formats", () => {
    for (const a of ["10.0.0.1/24", "fd00::1/64", "::/0", "2001:db8::a:0:0:1/128", "1:0:0:2::/64"]) expect(formatCidr(parseCidr(a)!)).toBe(a);
    for (const a of ["10.0.0", "10.0.0.256", "10.0.0.1/33", "01.2.3.4", "::1::", "fd00::/129", "1:2:3", "a/b/c", ""]) expect(parseCidr(a)).toBeNull();
    expect(canonical(parseCidr("10.0.0.77/24")!)).toBe("10.0.0.0/24");
    expect(contains(parseCidr("10.0.0.0/8")!, parseCidr("10.9.0.0/16")!)).toBe(true);
    expect(contains(parseCidr("::/0")!, parseCidr("10.9.0.0/16")!)).toBe(false);
  });
  it("picks the lowest gap", () => {
    expect(nextFree(cfg(), T, 4)).toBe("10.0.0.2/32");
    expect(nextFree(cfg({ peers: [p("10.0.0.2/32"), p("10.0.0.4/32")] }), T, 4)).toBe("10.0.0.3/32");
    expect(nextFree(cfg({ peers: [p("10.0.0.0/26")] }), T, 4)).toBe("10.0.0.64/32");
  });
  it("ignores full-tunnel routes on a peer", () => expect(nextFree(cfg({ peers: [p("0.0.0.0/0")] }), T, 4)).toBe("10.0.0.2/32"));
  it("reports a full subnet and never gives out broadcast", () => {
    const t = { ...T, addresses: ["10.0.0.1/30"] };
    expect(nextFree(cfg({ tunnels: [t] }), t, 4)).toBe("10.0.0.2/32");
    expect(nextFree(cfg({ tunnels: [t], peers: [p("10.0.0.2/32")] }), t, 4)).toBeNull();
    expect(() => allocate(cfg({ tunnels: [t], peers: [p("10.0.0.2/32")] }), t)).toThrow(/no free/i);
  });
  it("gives one address per family", () => {
    const t = { ...T, addresses: ["10.0.0.1/24", "fd00:1::1/64"] };
    expect(allocate(cfg({ tunnels: [t] }), t)).toEqual(["10.0.0.2/32", "fd00:1::2/128"]);
  });
  it("skips addresses that an old rule still opens", () => {
    const rules = [{ tracker: 1, type: "pass", interfaces: ["WireGuard"], floating: false, quick: false, ipprotocol: "inet", protocol: null, source: "10.0.0.2", sourcePort: null, destination: "any", destinationPort: null, descr: "old", disabled: false, log: false, extras: [] }] as FwConfig["rules"];
    expect(nextFree(cfg({ rules }), T, 4)).toBe("10.0.0.3/32");
    expect(() => assertAvailable(cfg({ rules }), T, ["10.0.0.2/32"])).toThrow(/old/);
  });
  it("uses the interface's address when the tunnel is assigned", () => {
    const c = cfg({ interfaces: [{ id: "opt1", device: "tun_wg0", descr: "VPN", enabled: true, addresses: ["10.9.0.1/24"] }] });
    expect(nextFree(c, T, 4)).toBe("10.9.0.2/32");
  });
});

describe("input and output safety", () => {
  it("refuses text that could add lines to a config", () => {
    expect(nameSchema.safeParse("a\nPostUp = x").success).toBe(false);
    expect(nameSchema.safeParse("Almaz [wgp:abcdefghijkl]").success).toBe(false);
  });
  it("validates rule lines", () => {
    const r = { action: "pass", protocol: "tcp", destination: "10.0.0.0/8", port: "443", log: false, descr: "" };
    expect(ruleSpec.safeParse(r).success).toBe(true);
    expect(ruleSpec.safeParse({ ...r, protocol: "any" }).success).toBe(false);
    expect(ruleSpec.safeParse({ ...r, port: "90:80" }).success).toBe(false);
    expect(ruleSpec.safeParse({ ...r, destination: "10.0.0.0/8; pass" }).success).toBe(false);
  });
  it("redacts secrets and defuses spreadsheet formulas", () => {
    expect(redact({ privateKey: "x", publicKey: "y", list: [{ psk: "z" }] })).toEqual({ privateKey: "[redacted]", publicKey: "y", list: [{ psk: "[redacted]" }] });
    expect(toCsv([{ id: 1, at: 0, workspaceId: 1, workspaceName: "=1+1", username: "a,b", ip: "", action: "", target: "", detail: null, result: "ok", error: null }])).toContain(`'=1+1,"a,b"`);
  });
  it("reads client configs and rejects others", () => {
    const k = generatePrivateKey();
    const ok = parseConf("a.conf", `[Interface]\r\nPrivateKey = ${k} # mine\r\nAddress = 10.0.0.2/32\r\nDNS = 1.1.1.1, 9.9.9.9\r\n\r\n[Peer]\r\nPublicKey = abc\r\nEndpoint = 203.0.113.20:9004\r\nAllowedIPs = 10.1.2.3/8`);
    expect(ok).toMatchObject({ error: null, dns: ["1.1.1.1", "9.9.9.9"], routes: ["10.0.0.0/8"], endpointHost: "203.0.113.20", publicKey: derivePublicKey(k) });
    for (const t of ["", "hello", "[Interface]\nPrivateKey = nope", `[Interface]\nPrivateKey = ${k}\n[Peer]\nA=1\n[Peer]\nA=2`]) expect(parseConf("x", t).error).toBeTruthy();
  });
});
