import { useState } from "react";
import type { AliasView } from "../../../shared/types.ts";
import { api, host, useWs } from "../api.ts";
import { RuleDialog, type RuleStart } from "../components/RuleDialog.tsx";
import { Button, Confirm, Dialog, Field, IconButton, Notice, Text, useAction } from "../ui.tsx";

const toText = (a?: AliasView) => a?.entries.map((e) => `${host(e.value)}${e.note ? ` ${e.note}` : ""}`).join("\n") ?? "";
const toEntries = (s: string) => s.split("\n").map((l) => l.trim()).filter(Boolean).map((l) => { const [, value, note] = /^(\S+)\s*(.*)$/.exec(l)!; return { value: value!, note: note! }; });

function ListDialog({ list: a, onClose }: { list?: AliasView; onClose: () => void }) {
  const { ws, path, state, refresh } = useWs(), { busy, error, run } = useAction(), [removing, setRemoving] = useState(false);
  const [name, setName] = useState(""), [descr, setDescr] = useState(a?.descr ?? ""), [kind, setKind] = useState(a?.type === "port" ? "port" : "address"), [text, setText] = useState(toText(a));
  const save = () => run(async () => {
    const entries = toEntries(text), r = a ? await api.patch(`${path}/aliases/${a.name}`, { ...(descr !== a.descr && { descr }), ...(text !== toText(a) && { entries }) }) : await api.post<{ warnings: string[] }>(`${path}/aliases`, { name, kind, descr, entries });
    await refresh(); onClose(); return r;
  }, a ? "List saved" : "List added");
  if (removing && a) return <Confirm title={`Remove ${a.name} from ${ws.name}?`} action="Remove list" blocked={a.usedBy.length > 0} onClose={() => setRemoving(false)} onConfirm={async () => { const r = await api.del(`${path}/aliases/${a.name}`); await refresh(); onClose(); return r; }}>
    {a.usedBy.length ? <Notice tone="warn">It is still used by {a.usedBy.join(", ")}. Change that first.</Notice> : <p>No firewall rule or other list uses it. The portal cannot see NAT rules, routes or packages, so check in pfSense that they do not use it either.</p>}</Confirm>;
  const peers = state.peers.filter((p) => p.allowedIps.some((x) => !x.endsWith("/0")));
  const unchanged = !!a && descr === a.descr && text === toText(a);
  return (
    <Dialog wide title={a ? `Edit ${a.name} on ${ws.name}` : `Add an address list to ${ws.name}`} onClose={onClose}>
      <form onSubmit={(e) => { e.preventDefault(); void save(); }}>
        {!a && <div className="pair"><Text label="Name" required autoFocus maxLength={31} placeholder="Branch_offices" hint="Letters, numbers and _. It cannot be changed later." value={name} onValue={setName} />
          <Field label="Contains">{(p) => <select {...p} value={kind} onChange={(e) => setKind(e.target.value)}><option value="address">Addresses</option><option value="port">Ports</option></select>}</Field></div>}
        <Text label="Description" maxLength={200} value={descr} onValue={setDescr} />
        <Field label="Entries" hint={kind === "port" ? "One per line: a port, a range such as 8000:8100, or another port list. Anything after a space is a note." : "One per line: an address, a network, a host name, or another list. Anything after a space is a note."}>
          {(p) => <textarea {...p} className="mono" required rows={8} spellCheck={false} placeholder={kind === "port" ? "443 Web\n8000:8100" : "10.1.0.0/16 Head office\n10.0.10.5 Abebe's laptop"} value={text} onChange={(e) => setText(e.target.value)} />}</Field>
        {kind === "address" && peers.length > 0 && <Field label="Add a peer's address">{(p) => <select {...p} value="" onChange={(e) => { const x = state.peers.find((y) => y.publicKey === e.target.value); if (x) setText([text.trimEnd(), ...x.allowedIps.filter((y) => !y.endsWith("/0")).map((y) => `${host(y)} ${x.name.replaceAll("||", "|")}`.trim())].filter(Boolean).join("\n")); }}><option value="">Choose a peer</option>{peers.map((x) => <option key={x.publicKey} value={x.publicKey}>{x.name || "Unnamed"} ({x.allowedIps.map(host).join(", ")})</option>)}</select>}</Field>}
        {!!a?.usedBy.length && <Notice>Saving changes what these match: {a.usedBy.join(", ")}.</Notice>}
        {error && <Notice tone="error">{error}</Notice>}
        <footer>{a && <Button kind="quiet" className="remove" onClick={() => setRemoving(true)}>Remove list</Button>}<Button onClick={onClose}>Cancel</Button><Button kind="primary" type="submit" busy={busy} disabled={unchanged}>{a ? "Save list" : "Add list"}</Button></footer>
      </form>
    </Dialog>
  );
}

export function ListsPage() {
  const { ws, state, can, editable } = useWs(), admin = can("admin");
  const [edit, setEdit] = useState<string | "new" | null>(null), [rule, setRule] = useState<{ list: AliasView; start?: RuleStart } | null>(null);
  const groups: [string, AliasView[]][] = [["Involving the VPN", state.aliases.filter((a) => a.vpn)], ["Not used by any rule yet", state.aliases.filter((a) => !a.vpn && !a.usedBy.length)], ["Used only outside the VPN", state.aliases.filter((a) => !a.vpn && a.usedBy.length)]];
  const current = state.aliases.find((a) => a.name === edit);
  return (
    <>
      <div className="row spread"><h1>Address lists on {ws.name}</h1>{admin && <Button kind="primary" disabled={!editable} onClick={() => setEdit("new")}>Add list</Button>}</div>
      <p className="muted" style={{ maxWidth: "70ch" }}>Named lists of addresses or ports that firewall rules can use, called aliases in pfSense. Changing a list changes every rule that uses it.</p>
      {!state.aliases.length && <div className="sheet empty"><h2>No address lists</h2><p>Add a list to allow or block several addresses with one rule.</p></div>}
      {groups.filter(([, l]) => l.length).map(([title, list]) => (
        <section className="sheet stack" key={title}><h2>{title}</h2><div className="table-wrap"><table className="fold top-cells">
          <thead><tr><th>Name</th><th>Contains</th><th>Used by</th>{admin && <th><span className="sr">Actions</span></th>}</tr></thead>
          <tbody>{list.map((a) => <tr key={a.name}>
            <td><strong>{a.name}</strong>{a.descr && <span className="hint">{a.descr}</span>}</td>
            <td className="wide-s">{a.type === "port" && "Ports "}{a.entries.slice(0, 6).map((e) => host(e.value)).join(", ") || "Nothing"}{a.entries.length > 6 && ` and ${a.entries.length - 6} more`}</td>
            <td className="wide-s" data-l="Used by">{a.usedBy.length ? a.usedBy.map((u) => <span key={u} style={{ display: "block" }}>{u[0]!.toUpperCase() + u.slice(1)}</span>) : "Nothing"}</td>
            {admin && <td>{a.locked ? <span className="hint">{a.locked}</span> : <div className="row-actions"><Button disabled={!editable} aria-label={`Add rule for ${a.name}`} onClick={() => setRule({ list: a, start: a.type === "port" ? { port: a.name } : undefined })}>Add rule</Button><IconButton icon="edit" label={`Edit ${a.name}`} disabled={!editable} onClick={() => setEdit(a.name)} /></div>}</td>}
          </tr>)}</tbody></table></div></section>
      ))}
      {edit === "new" && <ListDialog onClose={() => setEdit(null)} />}{current && <ListDialog key={current.name} list={current} onClose={() => setEdit(null)} />}
      {rule && !rule.start && <Dialog title={`Add a rule for ${rule.list.name}`} onClose={() => setRule(null)}><p>Should the rule match traffic going to these addresses, or coming from them?</p>
        <footer><Button onClick={() => setRule({ ...rule, start: { source: rule.list.name, destination: "any" } })}>From {rule.list.name}</Button><Button kind="primary" onClick={() => setRule({ ...rule, start: { source: "any", destination: rule.list.name } })}>To {rule.list.name}</Button></footer></Dialog>}
      {rule?.start && <RuleDialog start={rule.start} onClose={() => setRule(null)} />}
    </>
  );
}
