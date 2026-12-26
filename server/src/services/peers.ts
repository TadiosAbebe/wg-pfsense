import QRCode from "qrcode";
import { AppError } from "../errors.ts";
import type { FirewallBackend, FwConfig, FwPeer } from "../backend/types.ts";
import { derivePublicKey, generatePrivateKey, generatePsk } from "../crypto/wg.ts";
import type { EditPeer, NewPeer } from "../../../shared/schemas.ts";
import type { RuleSpec } from "../../../shared/types.ts";
import { bits, canonical, contains, formatCidr, formatIp, isHost, parseCidr } from "../../../shared/ip.ts";
import { listsNaming } from "./aliases.ts";
import { allocate, assertAvailable, subnets } from "./ipam.ts";
import { collapse, lockedReason, renameRules, rulesOf, writePeerRules } from "./rules.ts";
import { list, type Workspace, type Workspaces } from "./workspaces.ts";

const NOT_CONFIRMED = "The change is saved on pfSense, but pfSense has not confirmed that it is active yet. Check the peer again in a minute.";
const normalise = (a: string) => { const c = parseCidr(a)!; return isHost(c) ? formatCidr(c) : canonical(c); };

export function findPeer(cfg: FwConfig, pk: string): FwPeer {
  const p = cfg.peers.find((x) => x.publicKey === pk);
  if (!p) throw new AppError("not_found", "This peer no longer exists on the firewall.");
  return p;
}
export function findTunnel(cfg: FwConfig, name: string | null) {
  const t = cfg.tunnels.find((x) => x.name === name);
  if (!t) throw new AppError("not_found", "This tunnel no longer exists on the firewall.");
  return t;
}

/** Address lists are the administrator's, so the portal points at them instead of editing them. */
const listWarnings = (cfg: FwConfig, ips: string[]) => listsNaming(cfg, ips)
  .map((a) => `The address list ${a.name} still contains this peer's old address. Update the list if it should not.`);

async function applied(...jobs: Promise<boolean>[]): Promise<string[]> {
  return (await Promise.all(jobs)).every(Boolean) ? [] : [NOT_CONFIRMED];
}
async function confirm(be: FirewallBackend, pk: string, want: Partial<FwPeer>): Promise<string[]> {
  const p = (await be.readConfig()).peers.find((x) => x.publicKey === pk);
  if (!p) return ["The peer is missing from pfSense after saving. Someone may be editing WireGuard there at the same time."];
  const bad = (want.enabled !== undefined && p.enabled !== want.enabled) || (want.allowedIps && p.allowedIps.join() !== want.allowedIps.join());
  return bad ? ["pfSense holds different values from the ones just saved. Someone may be editing WireGuard there at the same time."] : [];
}

export class Peers {
  constructor(private readonly store: Workspaces) {}

  create(ws: Workspace, input: NewPeer) {
    return ws.write(async (be, cfg) => {
      const t = findTunnel(cfg, input.tunnel), id = ws.row.id;
      const allowedIps = (input.allowedIps ?? allocate(cfg, t)).map(normalise);
      assertAvailable(cfg, t, allowedIps);
      const privateKey = input.publicKey ? null : generatePrivateKey();
      const publicKey = input.publicKey ?? derivePublicKey(privateKey!);
      if (cfg.peers.some((p) => p.publicKey === publicKey)) throw new AppError("conflict", "A peer with that public key already exists on this firewall.");
      const psk = generatePsk();
      const peer: FwPeer = {
        publicKey, enabled: true, tunnel: t.name, descr: input.name, allowedIps, endpoint: input.endpoint ?? null,
        port: input.endpoint ? input.port ?? 51820 : null, keepalive: input.keepalive || null,
      };
      const rules = await writePeerRules(be, cfg, peer, input.rules);
      try {
        // Stored first: a peer on the firewall whose key was lost could never be handed out.
        this.store.savePeer(id, publicKey, { privateKey, psk, dns: input.dns, clientRoutes: input.clientRoutes, mtu: input.mtu });
        const { publicKey: _, ...body } = peer;
        await be.createPeer(publicKey, { ...body, psk });
      } catch (e) {
        this.store.dropPeer(id, publicKey);
        await rules.undo();
        throw e;
      }
      const warnings = [...await applied(be.applyWireguard(), ...(rules.changed ? [be.applyFirewall()] : [])), ...await confirm(be, publicKey, peer)];
      return { publicKey, allowedIps, hasClientKey: !!privateKey, warnings };
    });
  }

  update(ws: Workspace, pk: string, patch: EditPeer) {
    return ws.write(async (be, cfg) => {
      const old = findPeer(cfg, pk), id = ws.row.id;
      const next: FwPeer = { ...old };
      if (patch.name !== undefined) next.descr = patch.name;
      if (patch.enabled !== undefined) next.enabled = patch.enabled;
      if (patch.endpoint !== undefined) next.endpoint = patch.endpoint;
      if (patch.port !== undefined) next.port = patch.port;
      if (patch.keepalive !== undefined) next.keepalive = patch.keepalive || null;
      if (patch.allowedIps !== undefined) next.allowedIps = patch.allowedIps.map(normalise);
      const moved = next.allowedIps.join() !== old.allowedIps.join();
      if (moved && old.tunnel) assertAvailable(cfg, findTunnel(cfg, old.tunnel), next.allowedIps, pk);

      const current = rulesOf(cfg, pk);
      const specs = moved && current.length ? collapse(current, old.descr) : null;
      if (specs) { const why = lockedReason(current); if (why) throw new AppError("conflict", why); }

      const body = {
        ...(next.descr !== old.descr && { descr: next.descr }), ...(next.enabled !== old.enabled && { enabled: next.enabled }),
        ...(next.keepalive !== old.keepalive && { keepalive: next.keepalive }), ...(moved && { allowedIps: next.allowedIps }),
        ...((next.endpoint !== old.endpoint || next.port !== old.port) && { endpoint: next.endpoint, port: next.endpoint ? next.port ?? 51820 : null }),
      };
      const touched = Object.keys(body).length > 0;
      if (touched) await be.updatePeer(pk, body);
      this.store.savePeer(id, pk, { dns: patch.dns, clientRoutes: patch.clientRoutes, mtu: patch.mtu });
      const rulesChanged = specs ? (await writePeerRules(be, cfg, next, specs)).changed
        : next.descr !== old.descr ? await renameRules(be, cfg, pk, old.descr, next.descr) : false;
      if (!touched && !rulesChanged) return { warnings: [] as string[] };
      const warnings = await applied(...(touched ? [be.applyWireguard()] : []), ...(rulesChanged ? [be.applyFirewall()] : []));
      if (moved) warnings.push(...listWarnings(cfg, old.allowedIps.filter((a) => !next.allowedIps.includes(a))));
      return { warnings: [...warnings, ...await confirm(be, pk, { enabled: next.enabled, allowedIps: next.allowedIps })] };
    });
  }

  remove(ws: Workspace, pk: string) {
    return ws.write(async (be, cfg) => {
      const { allowedIps } = findPeer(cfg, pk);
      await be.deletePeer(pk); // access ends first; the rules are then only leftovers
      const warnings = await applied(be.applyWireguard());
      const rules = rulesOf(cfg, pk);
      for (const r of rules) await be.deleteRule(r.tracker);
      if (rules.length) warnings.push(...await applied(be.applyFirewall()));
      this.store.dropPeer(ws.row.id, pk);
      return { warnings: [...warnings, ...listWarnings(cfg, allowedIps)] };
    });
  }

  setRules(ws: Workspace, pk: string, specs: RuleSpec[]) {
    return ws.write(async (be, cfg) => {
      const { changed } = await writePeerRules(be, cfg, findPeer(cfg, pk), specs);
      return { warnings: changed ? await applied(be.applyFirewall()) : [] };
    });
  }

  regenerate(ws: Workspace, pk: string) {
    return ws.write(async (be, cfg) => {
      const peer = findPeer(cfg, pk), id = ws.row.id;
      const privateKey = generatePrivateKey(), publicKey = derivePublicKey(privateKey), psk = generatePsk();
      const old = this.store.peerRow(id, pk);
      this.store.savePeer(id, publicKey, { privateKey, psk, dns: list(old?.dns), clientRoutes: list(old?.client_routes), mtu: old?.mtu ?? null });
      try { await be.updatePeer(pk, { newPublicKey: publicKey, psk }); } catch (e) { this.store.dropPeer(id, publicKey); throw e; }
      this.store.dropPeer(id, pk);
      const moved = await renameRules(be, cfg, pk, peer.descr, peer.descr, publicKey);
      return { publicKey, warnings: await applied(be.applyWireguard(), ...(moved ? [be.applyFirewall()] : [])) };
    });
  }

  async supplyKey(ws: Workspace, pk: string, privateKey: string, psk: string | null | undefined) {
    findPeer((await ws.snapshot()).config, pk);
    if (derivePublicKey(privateKey) !== pk) throw new AppError("bad_request", "That private key belongs to a different peer.");
    this.store.savePeer(ws.row.id, pk, { privateKey, psk });
  }

  async clientConfig(ws: Workspace, pk: string): Promise<{ filename: string; text: string; peerName: string }> {
    const { config: cfg } = await ws.snapshot();
    const peer = findPeer(cfg, pk), t = findTunnel(cfg, peer.tunnel), id = ws.row.id;
    const { privateKey, psk } = this.store.peerSecrets(id, pk);
    if (!privateKey) throw new AppError("conflict", "The portal does not have this peer's private key. Supply the key, or regenerate it.");
    const row = this.store.peerRow(id, pk), tr = this.store.tunnelRows(id).get(t.name);
    const endpointHost = tr?.endpoint_host || ws.row.endpoint_host;
    if (!endpointHost) throw new AppError("conflict", "Set the public address that clients connect to in this workspace's settings first.");

    const nets = subnets(cfg, t);
    const ips = peer.allowedIps.map(parseCidr).filter((c) => c !== null);
    const inside = ips.filter((c) => nets.some((n) => contains(n, c)));
    const address = (inside.length ? inside : ips.filter(isHost)).map((c) => `${formatIp(c.family, c.value)}/${bits(c.family)}`);
    if (!address.length) throw new AppError("conflict", "This peer has no address of its own, so a client config cannot be made.");
    const dns = list(row?.dns) ?? list(tr?.dns) ?? list(ws.row.dns) ?? [];
    const routes = list(row?.client_routes) ?? list(tr?.client_routes) ?? list(ws.row.client_routes) ?? ["0.0.0.0/0", "::/0"];
    const keepalive = ws.row.keepalive;
    const lines = [
      "[Interface]", `PrivateKey = ${privateKey}`, `Address = ${address.join(", ")}`,
      dns.length ? `DNS = ${dns.join(", ")}` : null, row?.mtu ? `MTU = ${row.mtu}` : null, "",
      "[Peer]", `PublicKey = ${t.publicKey}`, psk ? `PresharedKey = ${psk}` : null, `AllowedIPs = ${routes.join(", ")}`,
      `Endpoint = ${endpointHost.includes(":") ? `[${endpointHost}]` : endpointHost}:${tr?.endpoint_port ?? t.listenPort}`,
      keepalive ? `PersistentKeepalive = ${keepalive}` : null, "",
    ];
    // WireGuard apps use the file name as the tunnel name and accept at most 15 of these characters.
    const base = (peer.descr || "peer").normalize("NFKD").replace(/[^A-Za-z0-9_=+.-]+/g, "-").replace(/^[-.]+|[-.]+$/g, "").slice(0, 15) || "peer";
    return { filename: `${base}.conf`, text: lines.filter((l) => l !== null).join("\n"), peerName: peer.descr };
  }

  async qr(ws: Workspace, pk: string) {
    const { text } = await this.clientConfig(ws, pk);
    return QRCode.toString(text, { type: "svg", errorCorrectionLevel: "M", margin: 3 });
  }
}
