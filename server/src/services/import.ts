import { unzipSync } from "fflate";
import { AppError } from "../errors.ts";
import { derivePublicKey, isWgKey } from "../crypto/wg.ts";
import type { FwConfig, FwPeer } from "../backend/types.ts";
import type { ImportCommit } from "../../../shared/schemas.ts";
import * as S from "../../../shared/schemas.ts";
import type { ImportPreview } from "../../../shared/types.ts";
import { canonical, isHost, overlaps, parseCidr } from "../../../shared/ip.ts";
import { lockedReason, markerOf, ruleTarget, withMarker } from "./rules.ts";
import type { Workspace, Workspaces } from "./workspaces.ts";

type Upload = { name: string; data: string }[];
interface Parsed {
  file: string; error: string | null; publicKey: string; privateKey: string; psk: string | null; serverKey: string | null;
  dns: string[] | null; routes: string[] | null; mtu: number | null; endpointHost: string | null;
}
const MAX_FILE = 64 * 1024, MAX_TOTAL = 10 * 1024 * 1024, MAX_FILES = 1000;

export function parseConf(file: string, text: string): Parsed {
  const out: Parsed = { file, error: null, publicKey: "", privateKey: "", psk: null, serverKey: null, dns: null, routes: null, mtu: null, endpointHost: null };
  const bad = (error: string) => ({ ...out, privateKey: "", psk: null, error });
  let section = "", peers = 0;
  const v: Record<string, string> = {};
  for (const raw of text.replace(/^\uFEFF/, "").split(/\r?\n/)) {
    const l = raw.replace(/[#;].*$/, "").trim();
    if (!l) continue;
    const s = /^\[(\w+)\]$/.exec(l);
    if (s) { section = s[1]!.toLowerCase(); if (section === "peer") peers++; continue; }
    const kv = /^(\w+)\s*=\s*(.*)$/.exec(l);
    if (!kv || !section) return bad("This is not a WireGuard config.");
    const k = `${section}.${kv[1]!.toLowerCase()}`;
    v[k] = v[k] ? `${v[k]}, ${kv[2]}` : kv[2]!;
  }
  if (peers > 1) return bad("This config has several peers, so it is not a client config from one tunnel.");
  const key = v["interface.privatekey"];
  if (!key || !isWgKey(key)) return bad("No valid private key found.");
  out.privateKey = key;
  out.publicKey = derivePublicKey(key);
  const psk = v["peer.presharedkey"];
  if (psk && !isWgKey(psk)) return bad("The pre-shared key is not valid.");
  out.psk = psk || null;
  out.serverKey = v["peer.publickey"] ?? null;
  const split = (s?: string) => s?.split(",").map((x) => x.trim()).filter(Boolean);
  const dns = split(v["interface.dns"]), routes = split(v["peer.allowedips"]);
  if (dns?.length && dns.every((d) => S.host.safeParse(d).success)) out.dns = dns.slice(0, 6);
  if (routes?.length && routes.every((r) => parseCidr(r))) out.routes = routes.map((r) => canonical(parseCidr(r)!));
  const mtu = S.mtu.safeParse(Number(v["interface.mtu"]));
  if (mtu.success) out.mtu = mtu.data;
  const ep = /^\[?([^\]]+?)\]?:\d+$/.exec(v["peer.endpoint"] ?? "")?.[1];
  if (ep && S.host.safeParse(ep).success) out.endpointHost = ep;
  return out;
}

function readUpload(files: Upload): Parsed[] {
  const out: Parsed[] = [];
  let total = 0;
  const add = (name: string, body: Uint8Array) => {
    total += body.length;
    if (body.length > MAX_FILE || total > MAX_TOTAL || out.length >= MAX_FILES) throw new AppError("bad_request", "The upload is too large. Client configs are small text files; upload at most 1000 of them.");
    out.push(parseConf(name, new TextDecoder().decode(body)));
  };
  for (const f of files) {
    const body = Buffer.from(f.data, "base64");
    if (body.subarray(0, 4).toString("latin1") !== "PK\x03\x04") { add(f.name, body); continue; }
    let declared = total, count = out.length;
    let entries: Record<string, Uint8Array>;
    try {
      entries = unzipSync(body, {
        filter: (e) => {
          const base = e.name.split("/").pop()!;
          if (!base.toLowerCase().endsWith(".conf") || base.startsWith(".") || e.name.startsWith("__MACOSX/")) return false;
          declared += e.originalSize; count++;
          if (e.originalSize > MAX_FILE || declared > MAX_TOTAL || count > MAX_FILES) throw new AppError("bad_request", `${f.name} is too large to import.`);
          return true;
        },
      });
    } catch (e) { if (e instanceof AppError) throw e; throw new AppError("bad_request", `${f.name} could not be opened as a zip file.`); }
    for (const [n, b] of Object.entries(entries)) add(n.split("/").pop()!, b);
  }
  return out;
}

export class Importer {
  constructor(private readonly store: Workspaces) {}

  private analyse(ws: Workspace, cfg: FwConfig, upload: Upload) {
    const parsed = readUpload(upload), rows = this.store.peerRows(ws.row.id);
    const matched = new Map<string, Parsed>(), files: ImportPreview["files"] = [];
    for (const p of parsed) {
      const peer = p.error ? undefined : cfg.peers.find((x) => x.publicKey === p.publicKey);
      const name = peer ? peer.descr || peer.publicKey : null;
      const push = (result: ImportPreview["files"][number]["result"], message: string) => files.push({ file: p.file, result, message, peer: name });
      if (p.error) push("invalid", p.error);
      else if (!peer) push("no_peer", "No peer on this firewall uses this key.");
      else if (p.serverKey !== cfg.tunnels.find((t) => t.name === peer.tunnel)?.publicKey) push("other_server", "The key matches a peer, but the config is for a different server or an old tunnel key.");
      else if (rows.get(p.publicKey)?.private_key) push("already", "The portal already has this peer's key.");
      else if (matched.has(p.publicKey)) push("already", "Another file in this upload is for the same peer.");
      else { matched.set(p.publicKey, p); push("matched", "Ready to import."); }
    }
    return { matched, files, rows };
  }

  private ruleCandidates(cfg: FwConfig): ImportPreview["rules"] {
    const out: ImportPreview["rules"] = [];
    for (const r of cfg.rules) {
      if (r.floating || markerOf(r)) continue;
      const src = parseCidr(r.source);
      const owners = src ? cfg.peers.filter((p) => p.allowedIps.some((a) => { const c = parseCidr(a); return c && canonical(c) === canonical(src); })) : [];
      if (owners.length !== 1) continue;
      const p = owners[0]!, target = ruleTarget(cfg, p.tunnel);
      if (r.interfaces.length !== 1 || r.interfaces[0] !== target) continue;
      const reason = p.allowedIps.length > 1 ? "This peer has several addresses and the rule covers only one of them." : lockedReason([{ ...r }]);
      out.push({
        tracker: r.tracker, peerKey: p.publicKey, peerName: p.descr || p.publicKey, descr: r.descr,
        summary: `${r.type} ${r.protocol ?? "any"} to ${r.destination}${r.destinationPort ? ` port ${r.destinationPort}` : ""}`, eligible: !reason, reason,
      });
    }
    return out;
  }

  async preview(ws: Workspace, upload: Upload): Promise<ImportPreview> {
    const { config: cfg } = await ws.snapshot();
    const { matched, files, rows } = this.analyse(ws, cfg, upload);
    const hosts = new Set([...matched.values()].map((m) => m.endpointHost).filter((h): h is string => h !== null));
    return {
      tunnels: cfg.tunnels.map((t) => ({ name: t.name, descr: t.descr, peers: cfg.peers.filter((p) => p.tunnel === t.name).length })),
      peers: cfg.peers.map((p) => ({
        publicKey: p.publicKey, name: p.descr, tunnel: p.tunnel, allowedIps: p.allowedIps, file: matched.get(p.publicKey)?.file ?? null,
        key: rows.get(p.publicKey)?.private_key ? "stored" as const : matched.has(p.publicKey) ? "in_upload" as const : "missing" as const, problems: problems(cfg, p),
      })),
      files, rules: this.ruleCandidates(cfg), suggestedEndpoint: !ws.row.endpoint_host && hosts.size === 1 ? [...hosts][0]! : null,
    };
  }

  commit(ws: Workspace, input: ImportCommit) {
    return ws.write(async (be, cfg) => {
      const { matched } = this.analyse(ws, cfg, input.files), id = ws.row.id;
      const candidates = new Map(this.ruleCandidates(cfg).filter((r) => r.eligible).map((r) => [r.tracker, r]));
      const names = Object.entries(input.names).filter(([pk, n]) => cfg.peers.some((p) => p.publicKey === pk && p.descr !== n));
      this.store.db.transaction(() => {
        for (const [pk, m] of matched) this.store.savePeer(id, pk, { privateKey: m.privateKey, psk: m.psk, dns: m.dns, clientRoutes: m.routes, mtu: m.mtu });
      })();
      if (input.endpointHost) this.store.updateDefaults(id, { endpointHost: input.endpointHost });
      for (const [pk, descr] of names) await be.updatePeer(pk, { descr });
      let rules = 0;
      for (const t of new Set(input.takeRules)) {
        const c = candidates.get(t);
        if (c) { await be.updateRuleDescr(t, withMarker(c.descr, c.peerKey)); rules++; }
      }
      // Only descriptions changed on the firewall. Applying clears pfSense's "pending changes" notice.
      const ok = await Promise.all([names.length ? be.applyWireguard() : true, rules ? be.applyFirewall() : true]);
      return { keys: matched.size, rules, renamed: names.length, warnings: ok.every(Boolean) ? [] : ["pfSense has not confirmed the change yet."] };
    });
  }
}

function problems(cfg: FwConfig, p: FwPeer): string[] {
  const out: string[] = [];
  if (!p.descr) out.push("No name");
  if (!p.tunnel) out.push("Not attached to a tunnel");
  if (!p.allowedIps.length) out.push("No allowed addresses");
  if (cfg.peers.filter((o) => o.publicKey === p.publicKey).length > 1) out.push("Its public key appears more than once");
  const mine = p.allowedIps.map(parseCidr).filter((c) => c !== null && c.prefix > 0);
  for (const o of cfg.peers) {
    if (o === p || o.tunnel !== p.tunnel) continue;
    const hit = o.allowedIps.map(parseCidr).some((a) => a && a.prefix > 0 && mine.some((m) => canonical(a) === canonical(m!) || ((isHost(a) || isHost(m!)) && overlaps(a, m!))));
    if (hit) out.push(`Its address overlaps with "${o.descr || o.publicKey}"`);
  }
  return out;
}
