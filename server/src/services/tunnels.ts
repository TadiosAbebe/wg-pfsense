import { AppError } from "../errors.ts";
import type { FirewallBackend, FwConfig, NewRule } from "../backend/types.ts";
import { generatePrivateKey } from "../crypto/wg.ts";
import type { EditTunnel, NewTunnel } from "../../../shared/schemas.ts";
import { overlaps, parseCidr } from "../../../shared/ip.ts";
import { assignedInterface } from "./ipam.ts";
import { findTunnel } from "./peers.ts";
import { rulesOf, withMarker } from "./rules.ts";
import type { Workspace, Workspaces } from "./workspaces.ts";

const NOT_CONFIRMED = "The change is saved on pfSense, but pfSense has not confirmed that it is active yet.";
export const wanKey = (tunnel: string) => `wan:${tunnel}`;

function wanRule(name: string, descr: string, port: number): NewRule {
  return {
    type: "pass", interfaces: ["wan"], ipprotocol: "inet46", protocol: "udp", source: "any", destination: "wan:ip", destinationPort: String(port),
    descr: withMarker(`WireGuard ${descr}`, wanKey(name)), disabled: false, log: false,
  };
}

export class Tunnels {
  constructor(private readonly store: Workspaces) {}

  private assertFree(cfg: FwConfig, port: number | undefined, addresses: string[] | undefined, self?: string) {
    const other = cfg.tunnels.find((t) => t.name !== self && t.listenPort === port);
    if (other) throw new AppError("conflict", `Port ${port} is already used by ${other.descr || other.name}.`);
    for (const a of addresses ?? []) {
      const c = parseCidr(a)!;
      const used = [
        ...cfg.tunnels.filter((t) => t.name !== self).map((t) => ({ who: t.descr || t.name, at: t.addresses })),
        ...cfg.interfaces.filter((i) => i.device !== self).map((i) => ({ who: i.descr, at: i.addresses })),
      ].find((x) => x.at.some((y) => { const o = parseCidr(y); return o && overlaps(o, c); }));
      if (used) throw new AppError("conflict", `${a} overlaps with the network on ${used.who}.`);
    }
  }

  create(ws: Workspace, i: NewTunnel) {
    return ws.write(async (be, cfg) => {
      this.assertFree(cfg, i.listenPort, i.addresses);
      const name = await be.createTunnel({
        privateKey: generatePrivateKey(), descr: i.descr, enabled: i.enabled ?? true, listenPort: i.listenPort, mtu: i.mtu ?? 1420, addresses: i.addresses,
      });
      this.store.saveTunnel(ws.row.id, name, i);
      const warnings: string[] = [];
      if (!await be.applyWireguard()) warnings.push(NOT_CONFIRMED);
      if (i.wanRule) {
        try { await be.createRule(wanRule(name, i.descr, i.listenPort), null); if (!await be.applyFirewall()) warnings.push(NOT_CONFIRMED); }
        catch (e: any) { warnings.push(`The tunnel was created, but the WAN rule was not: ${e.message}`); }
      }
      if (!cfg.settings.enabled) warnings.push("WireGuard is turned off on this firewall, so the tunnel is not running yet.");
      return { name, warnings };
    });
  }

  update(ws: Workspace, name: string, p: EditTunnel) {
    return ws.write(async (be, cfg) => {
      const t = findTunnel(cfg, name), iface = assignedInterface(cfg, name);
      if (p.enabled === false && iface) throw new AppError("conflict", `This tunnel is assigned to the interface ${iface.descr}. Remove the assignment in pfSense before turning it off.`);
      const addressesChange = p.addresses !== undefined && !iface && p.addresses.join() !== t.addresses.join();
      if (p.addresses !== undefined && iface && p.addresses.join() !== iface.addresses.join()) {
        throw new AppError("conflict", `pfSense takes this tunnel's addresses from the interface ${iface.descr}. Change them under Interfaces in pfSense.`);
      }
      if (p.enabled === undefined || p.listenPort !== undefined || addressesChange) this.assertFree(cfg, p.listenPort ?? t.listenPort, addressesChange ? p.addresses : undefined, name);
      const body = {
        ...(p.descr !== undefined && p.descr !== t.descr && { descr: p.descr }), ...(p.enabled !== undefined && p.enabled !== t.enabled && { enabled: p.enabled }),
        ...(p.listenPort !== undefined && p.listenPort !== t.listenPort && { listenPort: p.listenPort }), ...(p.mtu !== undefined && p.mtu !== t.mtu && { mtu: p.mtu }),
        ...(addressesChange && { addresses: p.addresses }), ...(p.regenerateKey && { privateKey: generatePrivateKey() }),
      };
      const warnings: string[] = [];
      if (Object.keys(body).length) { await be.updateTunnel(name, body); if (!await be.applyWireguard()) warnings.push(NOT_CONFIRMED); }
      this.store.saveTunnel(ws.row.id, name, p);
      if (await this.syncWan(be, cfg, name, p.descr ?? t.descr, p.listenPort ?? t.listenPort, p.wanRule) && !await be.applyFirewall()) warnings.push(NOT_CONFIRMED);
      return { warnings };
    });
  }

  private async syncWan(be: FirewallBackend, cfg: FwConfig, name: string, descr: string, port: number, want: boolean | undefined): Promise<boolean> {
    const have = rulesOf(cfg, wanKey(name));
    if (want === false) { for (const r of have) await be.deleteRule(r.tracker); return have.length > 0; }
    const rule = wanRule(name, descr, port);
    if (!have.length) { if (want) await be.createRule(rule, null); return !!want; }
    const r = have[0]!;
    if (r.destinationPort === rule.destinationPort && r.descr === rule.descr) return false;
    await be.updateRule(r.tracker, { destinationPort: rule.destinationPort, descr: rule.descr });
    return true;
  }

  remove(ws: Workspace, name: string) {
    return ws.write(async (be, cfg) => {
      findTunnel(cfg, name);
      const n = cfg.peers.filter((p) => p.tunnel === name).length;
      if (n) throw new AppError("conflict", `This tunnel still has ${n} peer${n === 1 ? "" : "s"}. Remove them first.`);
      const iface = assignedInterface(cfg, name);
      if (iface) throw new AppError("conflict", `This tunnel is assigned to the interface ${iface.descr}. Remove the assignment in pfSense first.`);
      await be.deleteTunnel(name);
      const warnings = await be.applyWireguard() ? [] : [NOT_CONFIRMED];
      if (await this.syncWan(be, cfg, name, "", 0, false) && !await be.applyFirewall()) warnings.push(NOT_CONFIRMED);
      this.store.dropTunnel(ws.row.id, name);
      return { warnings };
    });
  }

  enableWireguard(ws: Workspace) {
    return ws.write(async (be) => { await be.enableWireguard(); return { warnings: await be.applyWireguard() ? [] : [NOT_CONFIRMED] }; });
  }
}
