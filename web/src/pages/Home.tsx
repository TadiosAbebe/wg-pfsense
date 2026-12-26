import { useQuery } from "@tanstack/react-query";
import { useEffect } from "react";
import { Link } from "react-router-dom";
import type { WorkspaceState, WorkspaceSummary } from "../../../shared/types.ts";
import { api, useSession, useWorkspaces } from "../api.ts";
import { Loading, Notice } from "../ui.tsx";
import { jacket } from "./Shell.tsx";

const CELLS = 36, plural = (n: number, w: string) => `${n} ${w}${n === 1 ? "" : "s"}`;

function Tile({ w }: { w: WorkspaceSummary }) {
  const { data: s, error } = useQuery({ queryKey: ["ws", w.id, "state"], queryFn: () => api.get<WorkspaceState>(`/workspaces/${w.id}/state`), refetchInterval: 30_000 });
  const down = !!error || !!s?.stale, online = s?.peers.filter((p) => p.status === "online").length ?? 0;
  const sorted = s ? [...s.peers].sort((a, b) => rank(a.status) - rank(b.status)) : [];
  // One square per peer; with more peers than squares, each square stands for an equal share of them.
  const peers = sorted.length > CELLS ? Array.from({ length: CELLS }, (_, i) => sorted[Math.floor(i * sorted.length / CELLS)]!) : sorted;
  return (
    <Link className="tile" to={`/w/${w.id}`} style={jacket(w.colour)}>
      <h2>{w.name}</h2>
      <div className="tile-cells" aria-hidden="true">{Array.from({ length: CELLS }, (_, i) => <span key={i} className={`cell ${down ? "" : peers[i]?.status ?? ""}`} />)}</div>
      <p className={down ? "act-block" : ""}>{down ? "Not answering" : !s ? "Checking…" : !s.wireguardEnabled ? "WireGuard is off" : !s.peers.length ? "No peers yet" : `${online} of ${plural(s.peers.length, "peer")} online`}</p>
      <p className="hint">{s && !error ? `${plural(s.tunnels.length, "tunnel")}, pfSense ${s.pfsenseVersion}` : "\u00a0"}</p>
    </Link>
  );
}
const rank = (s: string) => ["online", "idle", "disabled"].indexOf(s);

export function Home() {
  const { data, error } = useWorkspaces(), { data: s } = useSession(), owner = !!s?.user?.isOwner;
  useEffect(() => { document.title = "WireGuard portal"; }, []);
  if (error) return <Notice tone="error">{error.message}</Notice>;
  if (!data) return <Loading what="firewalls" />;
  if (!data.length && !owner) return <div className="sheet empty"><h1>No workspaces yet</h1><p>Your account has not been given a firewall to work on. Ask a portal owner to add you to a workspace.</p></div>;
  return <><h1>Firewalls</h1><div className="tiles">
    {data.map((w) => <Tile key={w.id} w={w} />)}
    {owner && <Link className="tile tile-add" to="/workspaces/new"><span className="plus" aria-hidden="true" /><h2>Add a firewall</h2></Link>}
  </div></>;
}
