import { useState } from "react";
import { NavLink, useNavigate, useParams, useSearchParams } from "react-router-dom";
import type { PeerView } from "../../../shared/types.ts";
import { ago, api, bytes, host, keyPath, useWs } from "../api.ts";
import { describe } from "../components/AccessEditor.tsx";
import { AddPeer } from "../components/AddPeer.tsx";
import { AddressMap, StateMark } from "../components/AddressMap.tsx";
import { EditPeer, PeerDialog } from "../components/PeerDialog.tsx";
import { TunnelDialog } from "../components/TunnelDialog.tsx";
import { Button, Confirm, IconButton, Switch, useAction, useToast } from "../ui.tsx";

export function PeersPage() {
  const { ws, state, can, editable, path, refresh } = useWs(), { tunnel: name } = useParams(), nav = useNavigate(), [q, setQ] = useSearchParams();
  const [adding, setAdding] = useState<{ ip: string | null } | null>(null), [dialog, setDialog] = useState<"new" | "edit" | "remove" | null>(null), [fresh, setFresh] = useState<string | null>(null), [editing, setEditing] = useState<string | null>(null);
  const single = state.tunnels.length === 1 ? state.tunnels[0] : undefined;
  const t = name ? state.tunnels.find((x) => x.name === name) : single;
  const peers = t && !(single && !name) ? state.peers.filter((p) => p.tunnel === t.name) : state.peers;
  const selected = state.peers.find((p) => p.publicKey === q.get("peer")) ?? null, edited = state.peers.find((p) => p.publicKey === editing);
  const select = (pk: string | null) => setQ(pk ? { peer: pk } : {}, { replace: true });
  const admin = can("admin"), adds = can("operator") && state.tunnels.length > 0, online = peers.filter((p) => p.status === "online").length;

  if (!state.tunnels.length && !state.peers.length) return (
    <div className="sheet empty"><h1>No tunnels on {ws.name}</h1><p>A tunnel is the WireGuard server on pfSense that peers connect to. Add one to start.</p>
      {admin && <Button kind="primary" disabled={!editable} onClick={() => setDialog("new")}>Add tunnel</Button>}{dialog === "new" && <TunnelDialog onClose={() => setDialog(null)} onMade={(n) => nav(`/w/${ws.id}/t/${n}`)} />}</div>
  );
  return (
    <>
      {(state.tunnels.length > 1 || admin || adds) && <div className="row spread"><nav className="tabs" aria-label="Tunnels">
        {state.tunnels.length > 1 && <NavLink end to={`/w/${ws.id}`}>All peers<span className="count">{state.peers.length}</span></NavLink>}
        {state.tunnels.map((x) => <NavLink key={x.name} to={`/w/${ws.id}/t/${x.name}`} className={x === t ? "active" : ""}>{x.descr || x.name}<span className="count">{state.peers.filter((p) => p.tunnel === x.name).length}</span></NavLink>)}
      </nav><div className="row">
        {admin && <Button disabled={!editable} onClick={() => setDialog("new")}>Add tunnel</Button>}
        {adds && <Button kind="primary" disabled={!editable} onClick={() => setAdding({ ip: null })}>Add peer</Button>}
      </div></div>}
      <div className="row spread">
        <div className="stack" style={{ gap: ".5rem" }}>
          <h1>{t ? t.descr || t.name : `All peers on ${ws.name}`}</h1>
          {t ? <dl className="facts">
            <div><dt>State</dt><dd>{!t.enabled ? "Off" : t.up ? "Running" : "Not running"}</dd></div><div><dt>Network</dt><dd>{t.addresses.join(", ") || "None"}</dd></div>
            <div><dt>Port</dt><dd>{t.listenPort}</dd></div><div><dt>Online</dt><dd>{online} of {peers.length}</dd></div><div><dt>Interface</dt><dd>{t.name}{t.assignedInterface && `, assigned to ${t.assignedInterface}`}</dd></div>
          </dl> : <p className="muted">{online} of {peers.length} online</p>}
        </div>
        <div className="row">
          {t && admin && <><Button disabled={!editable} onClick={() => setDialog("edit")}>Edit tunnel</Button>{!state.peers.some((p) => p.tunnel === t.name) && <Button kind="quiet" className="remove" disabled={!editable} onClick={() => setDialog("remove")}>Remove tunnel</Button>}</>}
        </div>
      </div>
      {t && <AddressMap key={t.name} tunnel={t} peers={state.peers.filter((p) => p.tunnel === t.name)} selected={selected?.publicKey ?? null} fresh={fresh} onPeer={select} onFree={can("operator") && editable ? (ip) => setAdding({ ip }) : null} />}
      <PeerTable peers={peers} showTunnel={!t && state.tunnels.length > 1} selected={selected?.publicKey ?? null} onSelect={select} onEdit={setEditing} empty={t ? "Add the first peer with the button above, or select a free square on the map." : "Add the first peer with the button above."} />
      {selected && <PeerDialog key={selected.publicKey} peer={selected} onClose={() => select(null)} onRekey={select} />}
      {edited && <EditPeer key={edited.publicKey} peer={edited} onClose={() => setEditing(null)} />}
      {adding && <AddPeer tunnel={t} address={adding.ip} onClose={() => setAdding(null)} onAdded={setFresh} />}
      {dialog === "new" && <TunnelDialog onClose={() => setDialog(null)} onMade={(n) => nav(`/w/${ws.id}/t/${n}`)} />}
      {dialog === "edit" && t && <TunnelDialog tunnel={t} onClose={() => setDialog(null)} />}
      {dialog === "remove" && t && <Confirm title={`Remove ${t.descr || t.name} from ${ws.name}?`} action="Remove tunnel" onClose={() => setDialog(null)} onConfirm={async () => { const r = await api.del(`${path}/tunnels/${t.name}`); await refresh(); nav(`/w/${ws.id}`); return r; }}>
        <p>The tunnel, its key and its WAN rule are removed from pfSense. This cannot be undone.</p></Confirm>}
    </>
  );
}

type Sort = "address" | "name" | "seen" | "traffic";
const SORT: Record<Sort, (a: PeerView, b: PeerView) => number> = {
  address: (a, b) => (a.allowedIps[0] ?? "").localeCompare(b.allowedIps[0] ?? "", undefined, { numeric: true }), name: (a, b) => a.name.localeCompare(b.name, undefined, { numeric: true }),
  seen: (a, b) => (b.latestHandshake ?? 0) - (a.latestHandshake ?? 0), traffic: (a, b) => b.rx + b.tx - a.rx - a.tx,
};

function PeerTable({ peers, showTunnel, selected, onSelect, onEdit, empty }: { peers: PeerView[]; showTunnel: boolean; selected: string | null; onSelect: (pk: string) => void; onEdit: (pk: string) => void; empty: string }) {
  const { path, can, editable, refresh, state } = useWs(), [find, setFind] = useState(""), [sort, setSort] = useState<Sort>("address"), [show, setShow] = useState("all"), { run } = useAction(), toast = useToast(), [pending, setPending] = useState<string | null>(null);
  const f = find.trim().toLowerCase();
  const rows = peers.filter((p) => (show === "all" || p.status === show) && (!f || [p.name, p.publicKey, ...p.allowedIps, p.remoteEndpoint ?? ""].some((x) => x.toLowerCase().includes(f)))).sort(SORT[sort]);
  if (!peers.length) return <div className="sheet empty"><h2>No peers yet</h2><p>{empty}</p></div>;
  const toggle = (p: PeerView, enabled: boolean) => {
    setPending(p.publicKey);
    void run(async () => { try { const r = await api.patch(`${path}/peers/${keyPath(p.publicKey)}`, { enabled }); await refresh(); return r; } catch (e: any) { toast(e.message, "error"); throw e; } }, `${p.name || "Peer"} is ${enabled ? "on" : "off"}`).finally(() => setPending(null));
  };
  return (
    <section className="sheet stack" aria-label="Peers">
      <div className="filters">
        <input type="search" aria-label="Find a peer" placeholder="Find by name, address or key" value={find} onChange={(e) => setFind(e.target.value)} />
        <select aria-label="Show" value={show} onChange={(e) => setShow(e.target.value)}><option value="all">All states</option><option value="online">Online</option><option value="idle">Idle</option><option value="disabled">Off</option></select>
        <select aria-label="Sort by" value={sort} onChange={(e) => setSort(e.target.value as Sort)}><option value="address">Sort by address</option><option value="name">Sort by name</option><option value="seen">Sort by last seen</option><option value="traffic">Sort by traffic</option></select>
      </div>
      <div className="table-wrap"><table className="fold">
        <thead><tr><th>Name</th><th>State</th><th>Address</th>{showTunnel && <th>Tunnel</th>}<th>Last seen</th><th className="num">Received</th><th className="num">Sent</th><th>Access</th>{can("operator") && <th>On</th>}</tr></thead>
        <tbody>{rows.map((p) => (
          <tr key={p.publicKey} className={`pick${p.publicKey === selected ? " on" : ""}`} onClick={() => onSelect(p.publicKey)}>
            <td><button type="button" className="linkish" aria-haspopup="dialog">{p.name || <span className="muted">Unnamed peer</span>}</button></td>
            <td><StateMark state={p.status} /></td><td className="wide-s">{p.allowedIps.map(host).join(", ") || "None"}</td>
            {showTunnel && <td className="wide-s" data-l="Tunnel">{state.tunnels.find((t) => t.name === p.tunnel)?.descr || p.tunnel || "None"}</td>}
            <td className="nowrap" data-l="Last seen">{ago(p.latestHandshake)}</td><td className="num hide-s">{bytes(p.rx)}</td><td className="num hide-s">{bytes(p.tx)}</td>
            <td className="hide-s">{describe(p.rules, p.openBy)}{p.warnings.length > 0 && <span className="hint" style={{ color: "var(--warn)" }}>Needs attention</span>}</td>
            {can("operator") && <td><div className="row-actions"><Switch label={`${p.enabled ? "Turn off" : "Turn on"} ${p.name || "peer"}`} checked={p.enabled} disabled={!editable || pending === p.publicKey} onChange={(v) => toggle(p, v)} />
              <IconButton icon="edit" label={`Edit ${p.name || "peer"}`} aria-haspopup="dialog" disabled={!editable} onClick={(e) => { e.stopPropagation(); onEdit(p.publicKey); }} /></div></td>}
          </tr>))}</tbody>
      </table></div>
      {!rows.length && <div className="empty"><p>No peer matches. <button className="linkish" style={{ textDecoration: "underline" }} onClick={() => { setFind(""); setShow("all"); }}>Show all peers</button></p></div>}
    </section>
  );
}
