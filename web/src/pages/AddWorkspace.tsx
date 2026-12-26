import { useQuery } from "@tanstack/react-query";
import { useState } from "react";
import { useNavigate, useSearchParams } from "react-router-dom";
import type { ConnectionCheck, SetupView } from "../../../shared/types.ts";
import { WORKSPACE_COLOURS } from "../../../shared/types.ts";
import { api, qc, useWorkspaces } from "../api.ts";
import { AddressField, KeyFields, NameFields, TestConnection, type Conn } from "../components/ConnectionFields.tsx";
import { SetupSteps } from "../components/SetupSteps.tsx";
import { Button, Loading, Notice, Text, useAction } from "../ui.tsx";

export function AddWorkspace() {
  const nav = useNavigate(), [q, setQ] = useSearchParams(), id = q.get("setup"), byHand = q.has("manual");
  const { data } = useWorkspaces(), { busy, error, run } = useAction(), [endpointHost, setHost] = useState("");
  const [v, set] = useState<Conn>({ name: "", colour: WORKSPACE_COLOURS[(data?.length ?? 0) % WORKSPACE_COLOURS.length]!, url: "", apiKey: "", ca: "" });
  const setup = useQuery({ queryKey: ["setup", id], queryFn: () => api.get<SetupView>(`/setups/${id}`), enabled: !!id, staleTime: Infinity });
  const added = async (ws: number) => { await qc.invalidateQueries({ queryKey: ["workspaces"] }); nav(`/w/${ws}/import`); };

  if (id) return (
    <div className="narrow stack"><div className="row spread"><h1>Connect {setup.data?.name ?? "a firewall"}</h1><Button kind="quiet" onClick={() => setQ({})}>Start over</Button></div>
      {setup.error ? <Notice tone="error">{setup.error.message}</Notice> : !setup.data ? <Loading what="setup script" /> :
        <SetupSteps url={setup.data.url} script={setup.data.script} action="Connect firewall" onCode={async (code) => {
          const r = await api.post<{ id: number | null; checks: ConnectionCheck[] }>(`/setups/${id}/finish`, { code });
          if (r.id !== null) await added(r.id);
          return r.checks;
        }} />}
    </div>
  );
  const submit = () => run(async () => {
    if (byHand) return added((await api.post<{ id: number }>("/workspaces", { ...v, ca: v.ca.trim() || null, endpointHost })).id);
    const s = await api.post<SetupView>("/setups", { name: v.name, colour: v.colour, url: v.url, endpointHost });
    qc.setQueryData(["setup", s.id], s); setQ({ setup: s.id });
  }, byHand ? `${v.name} added` : undefined);
  return (
    <div className="narrow stack"><div><h1>Add a firewall</h1><p className="muted">{byHand ? "Enter the key and certificate you created in pfSense." : "The portal makes a script that prepares pfSense. You run it once and paste the result back."}</p></div>
      <form className="sheet stack" onSubmit={(e) => { e.preventDefault(); void submit(); }}>
        <NameFields v={v} set={set} /><AddressField v={v} set={set} />{byHand && <KeyFields v={v} set={set} />}
        <Text label="Public address for clients" hint="The host name or IP that peers connect to. You can set this later." placeholder="vpn.example.com" value={endpointHost} onValue={setHost} />
        {byHand && <TestConnection v={v} />}
        {error && <Notice tone="error">{error}</Notice>}
        <footer><Button kind="quiet" onClick={() => setQ(byHand ? {} : { manual: "" })}>{byHand ? "Use the setup script" : "I already have an API key"}</Button><Button kind="primary" type="submit" busy={busy}>{byHand ? "Add firewall" : "Make setup script"}</Button></footer>
      </form></div>
  );
}
