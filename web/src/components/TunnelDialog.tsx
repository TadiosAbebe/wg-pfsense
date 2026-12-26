import { useState } from "react";
import type { TunnelView } from "../../../shared/types.ts";
import { api, splitList, useWs } from "../api.ts";
import { Button, Check, Confirm, Dialog, Notice, Text, useAction } from "../ui.tsx";

export function TunnelDialog({ tunnel: t, onClose, onMade }: { tunnel?: TunnelView; onClose: () => void; onMade?: (name: string) => void }) {
  const { ws, path, state, refresh } = useWs(), { busy, error, run } = useAction(), [rekey, setRekey] = useState(false);
  const freePort = () => { let p = 51820; while (state.tunnels.some((x) => x.listenPort === p)) p++; return p; };
  const [f, set] = useState({ descr: t?.descr ?? "", port: String(t?.listenPort ?? freePort()), addresses: t?.addresses.join(", ") ?? "", mtu: String(t?.mtu ?? 1420), endpointHost: t?.endpointHost ?? "", endpointPort: t?.endpointPort?.toString() ?? "", dns: t?.dns?.join(", ") ?? "", routes: t?.clientRoutes?.join(", ") ?? "" });
  const [enabled, setEnabled] = useState(t?.enabled ?? true), [wanRule, setWan] = useState(t?.wanRule ?? true);
  const on = (k: keyof typeof f) => (v: string) => set({ ...f, [k]: v }), orNull = (s: string) => (splitList(s).length ? splitList(s) : null);
  const save = () => run(async () => {
    const b = { descr: f.descr, enabled, listenPort: Number(f.port), addresses: splitList(f.addresses), mtu: Number(f.mtu), endpointHost: f.endpointHost, endpointPort: f.endpointPort ? Number(f.endpointPort) : null, dns: orNull(f.dns), clientRoutes: orNull(f.routes), wanRule };
    const r = t ? await api.patch<{ name?: string; warnings: string[] }>(`${path}/tunnels/${t.name}`, b) : await api.post<{ name?: string; warnings: string[] }>(`${path}/tunnels`, b);
    await refresh(); onClose(); if (r.name) onMade?.(r.name); return r;
  }, t ? "Tunnel saved" : "Tunnel added");
  if (rekey && t) return <Confirm title={`Make a new key for ${t.descr || t.name} on ${ws.name}?`} action="Make a new key" typed={ws.name} onClose={() => setRekey(false)} onConfirm={async () => { const r = await api.patch(`${path}/tunnels/${t.name}`, { regenerateKey: true }); await refresh(); onClose(); return r; }}>
    <Notice tone="warn">Every peer on this tunnel is disconnected until it gets a new config.</Notice></Confirm>;
  return (
    <Dialog wide title={t ? `Edit ${t.descr || t.name} on ${ws.name}` : `Add a tunnel to ${ws.name}`} onClose={onClose}>
      <form onSubmit={(e) => { e.preventDefault(); void save(); }}>
        <Text label="Name" required autoFocus={!t} placeholder="Staff VPN" value={f.descr} onValue={on("descr")} />
        <div className="pair">
          <Text label="Tunnel address" required={!t?.assignedInterface} disabled={!!t?.assignedInterface} placeholder="10.0.10.1/24" hint={t?.assignedInterface ? `Set on the interface ${t.assignedInterface} in pfSense.` : "The firewall's own address and the network peers get theirs from."} value={f.addresses} onValue={on("addresses")} />
          <Text label="Listen port" required inputMode="numeric" hint={t ? "Changing this disconnects peers until they get a new config." : "UDP. Each tunnel needs its own."} value={f.port} onValue={on("port")} />
        </div>
        <Check label="Allow connections from the internet" hint="Adds a WAN rule for the listen port. Turn this off if you manage that rule yourself." checked={wanRule} onChange={setWan} />
        <Check label="Tunnel is on" checked={enabled} disabled={!!t?.assignedInterface} onChange={setEnabled} hint={t?.assignedInterface ? "pfSense keeps assigned tunnels on." : undefined} />
        <details><summary>Client defaults and MTU</summary><div className="pair">
          <Text label="Public address" hint={`What clients connect to. Empty uses ${ws.endpointHost || "the workspace setting"}.`} value={f.endpointHost} onValue={on("endpointHost")} />
          <Text label="Public port" inputMode="numeric" hint="Only if it differs from the listen port." value={f.endpointPort} onValue={on("endpointPort")} />
          <Text label="DNS servers" placeholder={ws.dns.join(", ") || "None"} value={f.dns} onValue={on("dns")} /><Text label="Client routes" placeholder={ws.clientRoutes.join(", ")} value={f.routes} onValue={on("routes")} />
          <Text label="Tunnel MTU" inputMode="numeric" value={f.mtu} onValue={on("mtu")} />
        </div></details>
        {error && <Notice tone="error">{error}</Notice>}
        <footer>{t && <Button kind="quiet" className="remove" onClick={() => setRekey(true)}>Make a new key</Button>}<Button onClick={onClose}>Cancel</Button><Button kind="primary" type="submit" busy={busy}>{t ? "Save tunnel" : "Add tunnel"}</Button></footer>
      </form>
    </Dialog>
  );
}
