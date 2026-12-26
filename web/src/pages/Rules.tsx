import { useState } from "react";
import { Link } from "react-router-dom";
import { useWs } from "../api.ts";
import { RuleDialog } from "../components/RuleDialog.tsx";
import { Button, IconButton } from "../ui.tsx";

const WORD: Record<string, string> = { pass: "Allow", block: "Block", reject: "Reject" };
export function RulesPage() {
  const { ws, state, can, editable } = useWs(), admin = can("admin"), [edit, setEdit] = useState<number | "new" | null>(null), current = state.rules.find((r) => r.tracker === edit), groups = [...new Set(state.rules.map((r) => r.interface))];
  groups.sort((a, b) => Number(b === "Floating") - Number(a === "Floating") || Number(b === "WireGuard") - Number(a === "WireGuard"));
  const name = (s: string): string => {
    if (s === "any") return "Any";
    if (s.startsWith("!")) return `Not ${name(s.slice(1))}`;
    if (s === "(self)") return "This firewall";
    const own = s.endsWith(":ip"), i = state.interfaces.find((x) => x.id === (own ? s.slice(0, -3) : s));
    return i ? `${i.name} ${own ? "address" : "network"}` : s;
  };
  return (
    <>
      <div className="stack" style={{ gap: ".5rem" }}><div className="row spread"><h1>Firewall rules on {ws.name}</h1>{admin && <Button kind="primary" disabled={!editable} onClick={() => setEdit("new")}>Add rule</Button>}</div><p className="muted" style={{ maxWidth: "70ch" }}>Every pfSense rule that involves the VPN: those on tunnel interfaces, those that name VPN addresses, and those that let clients connect. Within an interface the first match wins. Change a peer's own rules from the peer.</p></div>
      {!groups.length && <div className="sheet empty"><h2>No rules for these tunnels</h2><p>Without a rule, pfSense blocks everything peers send. Give a peer access to create the first one.</p></div>}
      {groups.map((g) => (
        <section className="sheet stack" key={g}><h2>{g}</h2><div className="table-wrap"><table className="fold">
          <thead><tr><th>Action</th><th>From</th><th>To</th><th>Protocol</th><th>Description</th><th>Belongs to</th>{admin && <th><span className="sr">Edit</span></th>}</tr></thead>
          <tbody>{state.rules.filter((r) => r.interface === g).map((r) => {
            const p = state.peers.find((x) => x.publicKey === r.managedPeer);
            return <tr key={r.tracker} className={r.disabled ? "muted" : ""}>
              <td><span className={r.disabled ? "" : `act-${r.action}`}>{WORD[r.action]}</span>{r.disabled && " (off)"}</td><td data-l="From">{p ? <Link to={`/w/${ws.id}/t/${p.tunnel}?peer=${encodeURIComponent(p.publicKey)}`}>{p.name || r.source}</Link> : name(r.source)}</td>
              <td className="wide-s" data-l="To">{name(r.destination)}{r.port && ` port ${r.port}`}</td><td data-l="Protocol">{r.protocol === "any" ? "Any" : r.protocol.toUpperCase()}{r.ipVersion !== "inet46" && `, ${r.ipVersion === "inet" ? "IPv4" : "IPv6"}`}</td><td className="wide-s">{r.descr}</td><td data-l="Belongs to">{r.managedPeer ? "Peer" : r.managed ? "Tunnel" : "Firewall"}</td>{admin && <td>{r.locked ? !r.managed && <span className="hint">{r.locked}</span> : <IconButton icon="edit" label={`Edit rule ${r.descr || r.tracker}`} disabled={!editable} onClick={() => setEdit(r.tracker)} />}</td>}</tr>;
          })}</tbody></table></div></section>
      ))}
      {edit === "new" && <RuleDialog onClose={() => setEdit(null)} />}{current && <RuleDialog key={current.tracker} rule={current} onClose={() => setEdit(null)} />}
    </>
  );
}
