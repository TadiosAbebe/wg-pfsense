import { useEffect, useRef, useState } from "react";
import { Link } from "react-router-dom";
import type { ImportPreview } from "../../../shared/types.ts";
import { api, host, useWs } from "../api.ts";
import { Button, Check, Loading, Notice, Text, useAction } from "../ui.tsx";

type Upload = { name: string; data: string };
const read = (f: File) => new Promise<Upload>((ok, no) => { const r = new FileReader(); r.onload = () => ok({ name: f.name, data: String(r.result).split(",")[1] ?? "" }); r.onerror = () => no(new Error(`${f.name} could not be read.`)); r.readAsDataURL(f); });
const KEY = { stored: "Stored", in_upload: "In your upload", missing: "Missing" };

export function ImportPage() {
  const { ws, path, state, editable, refresh } = useWs(), scan = useAction(), save = useAction(), input = useRef<HTMLInputElement>(null);
  const [files, setFiles] = useState<Upload[]>([]), [pv, setPv] = useState<ImportPreview | null>(null), [rules, setRules] = useState<Set<number>>(new Set()), [names, setNames] = useState<Record<string, string>>({}), [endpoint, setEndpoint] = useState(""), [over, setOver] = useState(false);
  const [done, setDone] = useState<{ keys: number; rules: number; renamed: number } | null>(null);
  const preview = (list: Upload[]) => scan.run(async () => {
    const p = await api.post<ImportPreview>(`${path}/import/preview`, { files: list });
    setFiles(list); setPv(p); setRules(new Set(p.rules.filter((r) => r.eligible).map((r) => r.tracker))); setEndpoint(p.suggestedEndpoint ?? "");
  });
  useEffect(() => { void preview([]); }, []); // eslint-disable-line
  const add = (l: FileList | null) => { if (l?.length) { setDone(null); void scan.run(async () => { const n = await Promise.all([...l].map(read)); await preview([...files.filter((f) => !n.some((x) => x.name === f.name)), ...n]); }); } };
  if (!pv) return scan.error ? <Notice tone="error">{scan.error}</Notice> : <Loading what={`tunnels and peers from ${ws.name}`} />;
  const picked = Object.fromEntries(Object.entries(names).filter(([, v]) => v.trim())), keys = pv.peers.filter((p) => p.key === "in_upload").length;
  const parts = [keys && `${keys} key${keys > 1 ? "s" : ""}`, rules.size && `${rules.size} rule${rules.size > 1 ? "s" : ""}`, Object.keys(picked).length && `${Object.keys(picked).length} name${Object.keys(picked).length > 1 ? "s" : ""}`].filter(Boolean);
  const commit = () => save.run(async () => {
    const r = await api.post<{ keys: number; rules: number; renamed: number; warnings: string[] }>(`${path}/import/commit`, { files, takeRules: [...rules], names: picked, ...(endpoint && { endpointHost: endpoint }) });
    await refresh(); setDone(r); setNames({}); await preview([]); return r;
  }, "Import finished");
  const missing = pv.peers.filter((p) => p.key === "missing").length, bad = pv.files.filter((f) => f.result !== "matched");
  return (
    <>
      <div className="stack" style={{ gap: ".5rem" }}><h1>Import into {ws.name}</h1><p className="muted" style={{ maxWidth: "70ch" }}>All tunnels and peers on pfSense are already in the portal. Import adds what it needs to manage them fully: client keys, missing names and existing per-peer rules. Nothing changes until you import.</p></div>
      {done && <Notice action={<Link to={`/w/${ws.id}`}>Go to peers</Link>}>Imported {done.keys} client keys, took over {done.rules} rules and named {done.renamed} peers.</Notice>}
      {(scan.error || save.error) && <Notice tone="error">{scan.error ?? save.error}</Notice>}
      <section className="sheet stack">
        <h2>Client keys</h2><p>pfSense never stores a peer's private key. Upload the clients' existing .conf files, or a zip of them, to get QR codes and downloads for those peers. {missing ? `${missing} of ${pv.peers.length} peers have no key here.` : "Every peer has its key."}</p>
        <div className={`drop${over ? " over" : ""}`} onDragOver={(e) => { e.preventDefault(); setOver(true); }} onDragLeave={() => setOver(false)} onDrop={(e) => { e.preventDefault(); setOver(false); add(e.dataTransfer.files); }}>
          <Button busy={scan.busy} onClick={() => input.current?.click()}>Choose files</Button><input ref={input} type="file" multiple accept=".conf,.zip" hidden aria-label="Client configs" onChange={(e) => { add(e.target.files); e.target.value = ""; }} />
          <span className="hint">Or drop them here. Files are checked in memory and not kept.</span>
          {files.length > 0 && <span>{files.length} file{files.length > 1 ? "s" : ""} read, {keys} key{keys === 1 ? "" : "s"} matched. <button className="linkish" style={{ textDecoration: "underline" }} onClick={() => void preview([])}>Clear files</button></span>}
        </div>
        {bad.length > 0 && <details open><summary>{bad.length} file{bad.length > 1 ? "s" : ""} will not be imported</summary><div className="table-wrap"><table><tbody>{bad.map((f, i) => <tr key={i}><td>{f.file}</td><td>{f.message}{f.peer && ` (${f.peer})`}</td></tr>)}</tbody></table></div></details>}
        {pv.suggestedEndpoint && <Text label="Public address for new configs" hint="Taken from your files. This workspace has none set yet." value={endpoint} onValue={setEndpoint} />}
      </section>
      <section className="sheet stack"><h2>Firewall rules and address lists</h2><p>Already here, straight from pfSense: {state.rules.length} rule{state.rules.length === 1 ? "" : "s"} and {state.aliases.filter((a) => a.vpn).length} address or port list{state.aliases.filter((a) => a.vpn).length === 1 ? "" : "s"} that involve the VPN. There is nothing to import; edit them in place.</p>
        <div className="row"><Link className="btn" to={`/w/${ws.id}/rules`}>Open firewall rules</Link><Link className="btn" to={`/w/${ws.id}/lists`}>Open address lists</Link></div></section>
      {pv.rules.length > 0 && <section className="sheet stack"><h2>Existing rules for single peers</h2><p>Taking over a rule lets you edit it from the peer. Only its description changes in pfSense.</p>
        {pv.rules.map((r) => <Check key={r.tracker} disabled={!r.eligible} checked={rules.has(r.tracker)} label={`${r.peerName}: ${r.descr || r.summary}`} hint={r.reason ?? r.summary} onChange={(v) => setRules((s) => { const n = new Set(s); if (v) n.add(r.tracker); else n.delete(r.tracker); return n; })} />)}</section>}
      <section className="sheet stack"><h2>Peers found</h2><p className="muted">{pv.tunnels.map((t) => `${t.descr || t.name}: ${t.peers}`).join(", ") || "This firewall has no tunnels."}</p>
        {pv.peers.length > 0 && <div className="table-wrap"><table className="fold"><thead><tr><th>Name</th><th>Address</th><th>Client key</th><th>Check</th></tr></thead><tbody>{[...pv.peers].sort((a, b) => b.problems.length - a.problems.length).map((p) => (
          <tr key={p.publicKey}><td>{p.name || <input aria-label={`Name for ${p.allowedIps.map(host).join(", ")}`} placeholder="Give it a name" value={names[p.publicKey] ?? ""} onChange={(e) => setNames({ ...names, [p.publicKey]: e.target.value })} />}</td>
            <td>{p.allowedIps.map(host).join(", ")}</td><td data-l="Key">{KEY[p.key]}</td><td className="wide-s" style={{ color: p.problems.length ? "var(--warn)" : undefined }}>{p.problems.join(". ")}</td></tr>))}</tbody></table></div>}</section>
      <div className="row stick"><Button kind="primary" busy={save.busy} disabled={!editable || (!parts.length && !endpoint)} onClick={() => void commit()}>{parts.length ? `Import ${parts.join(", ")}` : endpoint ? "Save address" : "Nothing to import"}</Button></div>
    </>
  );
}
