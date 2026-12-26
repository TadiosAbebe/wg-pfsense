import type { WorkspaceState } from "../../../shared/types.ts";
import { assignedInterface, reservedAddresses, tunnelAddresses } from "./ipam.ts";
import { aliasViews, ruleLocked, vpnRuleTest } from "./firewall.ts";
import { analyse, collapse, lockedReason, markerId, markerOf, rulesOf, ruleTarget } from "./rules.ts";
import { wanKey } from "./tunnels.ts";
import { list, type Workspace, type Workspaces } from "./workspaces.ts";

/** WireGuard renews its handshake every two minutes while in use. */
const ONLINE_SECONDS = 180;

export async function readState(ws: Workspace, store: Workspaces): Promise<WorkspaceState> {
  const { config: cfg, status, at, stale } = await ws.snapshot();
  const rows = store.peerRows(ws.row.id), trows = store.tunnelRows(ws.row.id), now = Date.now() / 1000;
  const live = new Map(status.flatMap((t) => t.peers.map((p) => [`${t.name}|${p.publicKey}`, p] as const)));
  const byMarker = new Map(cfg.peers.map((p) => [markerId(p.publicKey), p]));
  const wanMarkers = new Set(cfg.tunnels.map((t) => markerId(wanKey(t.name))));
  return {
    fetchedAt: at, stale, problem: ws.problem && { kind: ws.problem.kind, message: ws.problem.message },
    pfsenseVersion: cfg.version, wireguardEnabled: cfg.settings.enabled,
    tunnels: cfg.tunnels.map((t) => {
      const r = trows.get(t.name);
      return {
        name: t.name, descr: t.descr, enabled: t.enabled, up: status.find((s) => s.name === t.name)?.up ?? false, listenPort: t.listenPort,
        publicKey: t.publicKey, mtu: t.mtu, addresses: tunnelAddresses(cfg, t), assignedInterface: assignedInterface(cfg, t.name)?.descr ?? null,
        rulesOn: ruleTarget(cfg, t.name), wanRule: rulesOf(cfg, wanKey(t.name)).length > 0, endpointHost: r?.endpoint_host ?? "",
        endpointPort: r?.endpoint_port ?? null, dns: list(r?.dns), clientRoutes: list(r?.client_routes), reserved: reservedAddresses(cfg, t),
      };
    }),
    peers: cfg.peers.map((p) => {
      const s = live.get(`${p.tunnel}|${p.publicKey}`), row = rows.get(p.publicKey), mine = rulesOf(cfg, p.publicKey), a = analyse(cfg, p);
      const on = p.enabled && !!s?.latestHandshake && now - s.latestHandshake < ONLINE_SECONDS;
      return {
        publicKey: p.publicKey, name: p.descr, tunnel: p.tunnel, enabled: p.enabled, status: !p.enabled ? "disabled" as const : on ? "online" as const : "idle" as const,
        allowedIps: p.allowedIps, endpoint: p.endpoint, port: p.port, keepalive: p.keepalive, latestHandshake: s?.latestHandshake ?? null,
        remoteEndpoint: s?.endpoint ?? null, rx: s?.rx ?? 0, tx: s?.tx ?? 0, hasClientKey: !!row?.private_key, dns: list(row?.dns),
        clientRoutes: list(row?.client_routes), mtu: row?.mtu ?? null, rules: collapse(mine, p.descr), rulesLocked: lockedReason(mine),
        warnings: a.warnings, openBy: a.openBy,
      };
    }),
    rules: cfg.rules.filter(vpnRuleTest(cfg)).map((r) => {
      const m = markerOf(r);
      return {
        tracker: r.tracker, interface: r.floating ? "Floating" : r.interfaces.map((i) => cfg.interfaces.find((x) => x.id === i)?.descr ?? i).join(", "),
        action: r.type, protocol: r.protocol ?? "any", source: r.source, destination: r.destination, port: r.destinationPort ?? "",
        descr: r.descr.replace(/ ?\[wgp:[^\]]+\]$/, ""), disabled: r.disabled, managed: !!m && (byMarker.has(m) || wanMarkers.has(m)),
        ipVersion: r.ipprotocol, log: r.log, extras: r.extras, locked: ruleLocked(cfg, r),
        managedPeer: m ? byMarker.get(m)?.publicKey ?? null : null,
      };
    }),
    aliases: aliasViews(cfg), wireguardGroup: cfg.settings.interfaceGroup !== "none", interfaces: cfg.interfaces.map((i) => ({ id: i.id, name: i.descr })),
  };
}
