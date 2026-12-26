import { useState } from "react";
import type { ConnectionCheck } from "../../../shared/types.ts";
import { WORKSPACE_COLOURS, type WorkspaceColour } from "../../../shared/types.ts";
import { api } from "../api.ts";
import { jacket } from "../pages/Shell.tsx";
import { Button, Field, Notice, Text, useAction } from "../ui.tsx";
import { Checks } from "./SetupSteps.tsx";

export interface Conn { name: string; colour: WorkspaceColour; url: string; apiKey: string; ca: string }
type Fields = { v: Conn; set: (v: Conn) => void };
export function NameFields({ v, set }: Fields) {
  return <>
    <Text label="Name" required placeholder="Bole office" value={v.name} onValue={(name) => set({ ...v, name })} />
    <fieldset><legend>Colour</legend><div className="row">{WORKSPACE_COLOURS.map((c) => <label key={c} className="check" style={jacket(c)}><input type="radio" name="colour" checked={v.colour === c} onChange={() => set({ ...v, colour: c })} /><span className="plug" />{c[0]!.toUpperCase() + c.slice(1)}</label>)}</div><p className="hint">Shown on every page of this workspace, so you always know which firewall you are changing.</p></fieldset>
  </>;
}
export const AddressField = ({ v, set }: Fields) =>
  <Text label="pfSense address" required type="url" placeholder="https://10.0.0.1" value={v.url} hint="The address of the pfSense web interface, as the portal reaches it." onValue={(url) => set({ ...v, url })} />;
type Saved = { saved?: { id: number; hasCa: boolean } };
export const ConnectionFields = (p: Fields & Saved) => <><NameFields {...p} /><AddressField {...p} /><KeyFields {...p} /></>;
export function KeyFields({ v, set, saved }: Fields & Saved) {
  const on = (k: keyof Conn) => (x: string) => set({ ...v, [k]: x });
  return <>
    <Text label="API key" required={!saved} type="password" autoComplete="off" hint={saved ? "Leave empty to keep the stored key." : "Create it in pfSense under System, REST API, Keys, as a user made for this portal."} value={v.apiKey} onValue={on("apiKey")} />
    <Field label="Certificate authority (PEM)" hint={saved?.hasCa ? "One is stored. Paste a new one to replace it." : "Needed if pfSense uses a self-signed certificate: export it under System, Certificates and paste it here."}>{(f) => <textarea {...f} rows={4} className="mono" value={v.ca} placeholder="-----BEGIN CERTIFICATE-----" onChange={(e) => on("ca")(e.target.value)} />}</Field>
  </>;
}
export function TestConnection({ v, workspaceId }: { v: Conn; workspaceId?: number }) {
  const { busy, error, run } = useAction(), [r, setR] = useState<ConnectionCheck[] | null>(null);
  return <div className="stack">
    <div><Button busy={busy} disabled={!v.url} onClick={() => void run(async () => { setR(null); setR((await api.post<{ checks: ConnectionCheck[] }>("/workspaces/test", { url: v.url, apiKey: v.apiKey || undefined, ca: v.ca.trim() || null, workspaceId })).checks); })}>Test connection</Button></div>
    {error && <Notice tone="error">{error}</Notice>}
    {r && <Checks checks={r} good="The portal can read everything it needs." bad="Some checks failed. Fix these before using the workspace." />}
  </div>;
}
