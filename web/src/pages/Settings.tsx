import { useQuery } from "@tanstack/react-query";
import { useState } from "react";
import type { ConnectionCheck } from "../../../shared/types.ts";
import { useNavigate } from "react-router-dom";
import { api, qc, splitList, useWs } from "../api.ts";
import { ConnectionFields, TestConnection, type Conn } from "../components/ConnectionFields.tsx";
import { RunIt, ScriptBox, SetupSteps } from "../components/SetupSteps.tsx";
import { Button, Check, Confirm, Dialog, Loading, Notice, Text, useAction } from "../ui.tsx";

export function SettingsPage() {
  const { ws, path, can, refresh, state } = useWs(), d = useAction(), c = useAction(), [remove, setRemove] = useState(false), [repair, setRepair] = useState(false);
  const [f, set] = useState({ endpointHost: ws.endpointHost, dns: ws.dns.join(", "), routes: ws.clientRoutes.join(", "), keepalive: String(ws.keepalive) });
  const [v, setV] = useState<Conn>({ name: ws.name, colour: ws.colour, url: ws.url, apiKey: "", ca: "" }), on = (k: keyof typeof f) => (x: string) => set({ ...f, [k]: x });
  return (
    <div className="narrow stack" style={{ gap: "1.5rem" }}>
      <div><h1>Settings for {ws.name}</h1>{state.pfsenseVersion && <p className="muted">pfSense {state.pfsenseVersion}</p>}</div>
      <form className="sheet stack" onSubmit={(e) => { e.preventDefault(); void d.run(async () => { await api.patch(`${path}/defaults`, { endpointHost: f.endpointHost, dns: splitList(f.dns), clientRoutes: splitList(f.routes), keepalive: Number(f.keepalive) }); await refresh(); }, "Defaults saved"); }}>
        <h2>Client defaults</h2>
        <Text label="Public address" hint="The host name or IP that clients connect to. Needed before configs can be made." placeholder="vpn.example.com" value={f.endpointHost} onValue={on("endpointHost")} />
        <Text label="DNS servers" hint="Empty leaves the client's own DNS in use." value={f.dns} onValue={on("dns")} />
        <Text label="Client routes" hint="What clients send into the tunnel. 0.0.0.0/0, ::/0 sends everything." value={f.routes} onValue={on("routes")} />
        <Text label="Client keepalive (seconds)" inputMode="numeric" hint="25 keeps clients behind home routers reachable. 0 turns it off." value={f.keepalive} onValue={on("keepalive")} />
        {d.error && <Notice tone="error">{d.error}</Notice>}<footer><Button kind="primary" type="submit" busy={d.busy}>Save defaults</Button></footer>
      </form>
      {can("owner") && <form className="sheet stack" onSubmit={(e) => { e.preventDefault(); void c.run(async () => {
        await api.patch(path, { name: v.name, colour: v.colour, url: v.url, ...(v.apiKey && { apiKey: v.apiKey }), ...(v.ca.trim() && { ca: v.ca }) }); setV({ ...v, apiKey: "", ca: "" }); await Promise.all([refresh(), qc.invalidateQueries({ queryKey: ["workspaces"] })]); }, "Connection saved"); }}>
        <h2>Connection</h2><ConnectionFields v={v} set={setV} saved={{ id: ws.id, hasCa: ws.hasCa }} /><TestConnection v={v} workspaceId={ws.id} />
        {c.error && <Notice tone="error">{c.error}</Notice>}<footer><Button kind="primary" type="submit" busy={c.busy}>Save connection</Button></footer>
      </form>}
      {can("owner") && <section className="sheet stack"><h2>Repair connection</h2><p>Use this after a pfSense update removed the REST API package, or when the certificate has expired. The script puts back only what is missing.</p><div><Button onClick={() => setRepair(true)}>Repair connection</Button></div></section>}
      {repair && <Repair onClose={() => setRepair(false)} />}
      {can("owner") && <section className="sheet stack"><h2>Remove workspace</h2><p>Removes this firewall from the portal, including stored client keys. You can also undo the setup on pfSense.</p><div><Button kind="danger" onClick={() => setRemove(true)}>Remove workspace</Button></div></section>}
      {remove && <Remove onClose={() => setRemove(false)} />}
    </div>
  );
}

function Repair({ onClose }: { onClose: () => void }) {
  const { ws, path, refresh } = useWs(), q = useQuery({ queryKey: ["ws", ws.id, "repair"], queryFn: () => api.get<{ script: string }>(`${path}/repair`), staleTime: Infinity });
  return <Dialog wide title={`Repair the connection to ${ws.name}`} onClose={onClose}>
    {q.error ? <Notice tone="error">{q.error.message}</Notice> : !q.data ? <Loading what="repair script" /> :
      <SetupSteps url={ws.url} script={q.data.script} action="Check connection" onCode={async (code) => {
        const r = await api.post<{ ok: boolean; checks: ConnectionCheck[] }>(`${path}/repair`, { code });
        if (r.ok) await refresh();
        return r.checks;
      }} />}
  </Dialog>;
}

function Remove({ onClose }: { onClose: () => void }) {
  const { ws, path } = useWs(), nav = useNavigate(), [undo, setUndo] = useState(false), [ran, setRan] = useState(false);
  const q = useQuery({ queryKey: ["ws", ws.id, "undo"], queryFn: () => api.get<{ script: string }>(`${path}/undo`), enabled: undo, staleTime: Infinity });
  return <Confirm title={`Remove ${ws.name} from the portal?`} action="Remove workspace" typed={ws.name} blocked={undo && !ran} onClose={onClose}
    onConfirm={async () => { await api.del(path); nav("/"); await qc.invalidateQueries({ queryKey: ["workspaces"] }); }}>
    <p>Stored client keys are deleted, so QR codes and downloads for its peers are lost. Tunnels, peers and rules on pfSense keep working.</p>
    <Check label="Also undo the setup on pfSense" hint="Removes the API key, the wg-portal user and the certificate that the setup script made. WireGuard and the REST API stay installed." checked={undo} onChange={(x) => { setUndo(x); setRan(false); }} />
    {undo && (q.error ? <Notice tone="error">{q.error.message}</Notice> : !q.data ? <Loading what="script" /> : <div className="section stack">
      <p>The portal is not allowed to do this itself, so run this script first. <RunIt url={ws.url} /></p>
      <ScriptBox script={q.data.script} />
      <Check label="The script printed “Finished.”" hint="After this workspace is removed, the portal can no longer make the script." checked={ran} onChange={setRan} />
    </div>)}
  </Confirm>;
}
