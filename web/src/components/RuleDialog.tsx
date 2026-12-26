import { useId, useState } from "react";
import type { FirewallRuleView } from "../../../shared/types.ts";
import { api, host, useWs } from "../api.ts";
import { Button, Check, Confirm, Dialog, Field, Notice, Text, useAction } from "../ui.tsx";

const PORTS = ["tcp", "udp", "tcp/udp"], KNOWN = ["any", ...PORTS, "icmp"];
export interface RuleStart { source?: string; destination?: string; port?: string }

/** Adds a firewall rule, or edits one in place. Only changed fields are sent, so options set in pfSense survive. */
export function RuleDialog({ rule: r, start, onClose }: { rule?: FirewallRuleView; start?: RuleStart; onClose: () => void }) {
  const { ws, path, state, refresh } = useWs(), { busy, error, run } = useAction(), id = useId(), [removing, setRemoving] = useState(false);
  const targets = [...new Set(state.tunnels.map((t) => t.rulesOn).filter((x): x is string => x !== null))];
  const places = [...targets.map((t) => ({ id: t, name: state.interfaces.find((i) => i.id === t)?.name ?? t })), ...(state.wireguardGroup && !targets.includes("WireGuard") ? [{ id: "WireGuard", name: "WireGuard" }] : []), ...state.interfaces.filter((i) => !targets.includes(i.id))];
  const first = { action: r?.action ?? "pass", protocol: r?.protocol ?? (start?.port ? "tcp" : "any"), source: r?.source ?? start?.source ?? "", destination: r?.destination ?? start?.destination ?? "", port: r?.port ?? start?.port ?? "", descr: r?.descr ?? "", log: r?.log ?? false, enabled: !r?.disabled };
  const [f, set] = useState(first), [iface, setIface] = useState(places[0]?.id ?? ""), [place, setPlace] = useState("auto");
  const on = <K extends keyof typeof f>(k: K) => (v: (typeof f)[K]) => set((o) => ({ ...o, [k]: v, ...(k === "protocol" && !PORTS.includes(v as string) && { port: "" }) }));
  const where = r?.interface ?? places.find((p) => p.id === iface)?.name ?? "", others = state.rules.filter((x) => x.interface === where && x.tracker && x.tracker !== r?.tracker);
  const save = () => run(async () => {
    const before = place === "auto" ? {} : { before: place === "last" ? null : Number(place) };
    const changed = Object.fromEntries(Object.entries(f).filter(([k, v]) => v !== first[k as keyof typeof f]));
    if (r && !Object.keys({ ...changed, ...before }).length) { onClose(); return; }
    const res = r ? await api.patch(`${path}/rules/${r.tracker}`, { ...changed, ...before }) : await api.post<{ warnings: string[] }>(`${path}/rules`, { ...f, interface: iface, ...before });
    await refresh(); onClose(); return res;
  }, r ? "Rule saved" : "Rule added");
  if (removing && r) return <Confirm title={`Remove this rule from ${ws.name}?`} action="Remove rule" onClose={() => setRemoving(false)} onConfirm={async () => { const x = await api.del(`${path}/rules/${r.tracker}`); await refresh(); onClose(); return x; }}>
    <p>{r.descr || "The rule"} on {r.interface} is deleted from pfSense. To stop it for now, turn it off instead.</p></Confirm>;
  return (
    <Dialog wide title={r ? `Edit rule on ${r.interface}` : `Add a firewall rule to ${ws.name}`} onClose={onClose}>
      <form onSubmit={(e) => { e.preventDefault(); void save(); }}>
        <datalist id={`${id}-a`}><option value="any" />{state.aliases.filter((a) => a.type !== "port").map((a) => <option key={a.name} value={a.name}>{a.descr || "Address list"}</option>)}{state.interfaces.map((i) => <option key={i.id} value={i.id}>{i.name} network</option>)}{state.peers.flatMap((p) => p.allowedIps.filter((a) => !a.endsWith("/0")).map((a) => <option key={p.publicKey + a} value={host(a)}>{p.name || "Unnamed peer"}</option>))}</datalist>
        <datalist id={`${id}-p`}>{state.aliases.filter((a) => a.type === "port").map((a) => <option key={a.name} value={a.name}>{a.descr || "Port list"}</option>)}</datalist>
        {!!r?.extras.length && <Notice>This rule also sets {r.extras.join(", ")} in pfSense. The portal keeps that as it is.</Notice>}
        {r?.interface === "Floating" && <Notice tone="warn">Floating rules can apply to other interfaces too, not only to the VPN.</Notice>}
        <div className="pair">
          <Field label="Action">{(p) => <select {...p} value={f.action} onChange={(e) => on("action")(e.target.value)}><option value="pass">Allow</option><option value="block">Block silently</option><option value="reject">Block and tell the sender</option></select>}</Field>
          {!r && <Field label="Interface" hint="Where the traffic enters the firewall.">{(p) => <select {...p} value={iface} onChange={(e) => { setIface(e.target.value); setPlace("auto"); }}>{places.map((i) => <option key={i.id} value={i.id}>{i.name}</option>)}</select>}</Field>}
        </div>
        <div className="pair">
          <Text label="From" required list={`${id}-a`} placeholder="Address, network, list or any" value={f.source} onValue={on("source")} />
          <Text label="To" required list={`${id}-a`} placeholder="Address, network, list or any" value={f.destination} onValue={on("destination")} />
        </div>
        <div className="pair">
          <Field label="Protocol">{(p) => <select {...p} value={f.protocol} onChange={(e) => on("protocol")(e.target.value)}><option value="any">Any</option><option value="tcp">TCP</option><option value="udp">UDP</option><option value="tcp/udp">TCP and UDP</option><option value="icmp">ICMP (ping)</option>{!KNOWN.includes(first.protocol) && <option value={first.protocol}>{first.protocol.toUpperCase()}</option>}</select>}</Field>
          <Text label="Port" list={`${id}-p`} placeholder="Any" disabled={!PORTS.includes(f.protocol)} value={f.port} onValue={on("port")} />
        </div>
        <Text label="Description" maxLength={200} value={f.descr} onValue={on("descr")} />
        <Field label="Position" hint="pfSense checks rules from top to bottom and stops at the first match.">{(p) => <select {...p} value={place} onChange={(e) => setPlace(e.target.value)}><option value="auto">{r ? "Where it is now" : "After specific rules, above the first catch-all"}</option>{others.map((x) => <option key={x.tracker} value={x.tracker}>Above: {x.descr || `${x.source} to ${x.destination}`}</option>)}<option value="last">Last</option></select>}</Field>
        <Check label="Rule is on" checked={f.enabled} onChange={on("enabled")} /><Check label="Log matching traffic" checked={f.log} onChange={on("log")} />
        {error && <Notice tone="error">{error}</Notice>}
        <footer>{r && <Button kind="quiet" className="remove" onClick={() => setRemoving(true)}>Remove rule</Button>}<Button onClick={onClose}>Cancel</Button><Button kind="primary" type="submit" busy={busy}>{r ? "Save rule" : "Add rule"}</Button></footer>
      </form>
    </Dialog>
  );
}
