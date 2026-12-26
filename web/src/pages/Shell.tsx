import { useQuery } from "@tanstack/react-query";
import { useEffect, useRef, useState, type CSSProperties, type ReactNode } from "react";
import { Link, NavLink, Outlet, useLocation, useParams } from "react-router-dom";
import type { WorkspaceDetail, WorkspaceState, WorkspaceSummary } from "../../../shared/types.ts";
import { api, atLeast, qc, useSession, useWorkspaces, WsContext } from "../api.ts";
import { pickTheme, useShownTheme } from "../theme.ts";
import { Button, IconButton, Loading, Notice, useAction } from "../ui.tsx";

export const jacket = (c?: string) => ({ "--jacket": c ? `var(--w-${c})` : "var(--line)" }) as CSSProperties;

function Menu({ label, end, children }: { label: ReactNode; end?: boolean; children: ReactNode }) {
  const [open, set] = useState(false), ref = useRef<HTMLDivElement>(null), at = useLocation();
  useEffect(() => set(false), [at]);
  useEffect(() => {
    if (!open) return;
    const out = (e: MouseEvent) => { if (!ref.current?.contains(e.target as Node)) set(false); };
    document.addEventListener("mousedown", out);
    return () => document.removeEventListener("mousedown", out);
  }, [open]);
  return (
    <div className={`menu${end ? " end" : ""}`} ref={ref} onBlur={(e) => { if (e.relatedTarget && !ref.current?.contains(e.relatedTarget as Node)) set(false); }}
      onKeyDown={(e) => { if (e.key === "Escape" && open) { set(false); ref.current?.querySelector("button")?.focus(); } }}>
      <button type="button" aria-expanded={open} onClick={() => set(!open)}>{label}</button>{open && <div className="menu-list">{children}</div>}
    </div>
  );
}

function Top({ current, nav }: { current?: WorkspaceSummary; nav?: ReactNode }) {
  const { data: list } = useWorkspaces(), { data: s } = useSession(), other = useShownTheme() === "dark" ? "light" : "dark", user = s!.user!;
  return (
    <header className="top" style={jacket(current?.colour)}>
      <div className="jacket" />
      <div className="top-in">
        <Menu label={current ? <><span className="plug" />{current.name}</> : "Workspaces"}>
          <Link to="/">All firewalls</Link>{!!list?.length && <hr />}
          {list?.map((w) => <Link key={w.id} to={`/w/${w.id}`} style={jacket(w.colour)} aria-current={w.id === current?.id || undefined}><span className="plug" />{w.name}</Link>)}
          {user.isOwner && <>{!!list?.length && <hr />}<Link to="/workspaces/new">Add a firewall</Link></>}
          {!user.isOwner && !list?.length && <p className="hint" style={{ padding: ".5rem" }}>You have no workspaces.</p>}
        </Menu>
        {nav}
        <IconButton className="theme" icon={other === "dark" ? "moon" : "sun"} label={`Switch to ${other} theme`} onClick={() => pickTheme(other)} />
        <Menu end label={user.username}>
          <Link to="/account">Your account</Link>
          {user.isOwner && <><Link to="/users">Users</Link><Link to="/audit">Audit log</Link></>}
          <hr />
          <button type="button" onClick={() => void api.post("/logout").finally(() => { qc.clear(); location.href = "/"; })}>Sign out</button>
        </Menu>
      </div>
    </header>
  );
}

export const Frame = () => <><Top /><main><Outlet /></main></>;

export function WorkspaceFrame() {
  const id = Number(useParams().id), path = `/workspaces/${id}`;
  const ws = useQuery({ queryKey: ["ws", id], queryFn: () => api.get<WorkspaceDetail>(path) });
  const st = useQuery({ queryKey: ["ws", id, "state"], queryFn: () => api.get<WorkspaceState>(`${path}/state`), refetchInterval: 10_000 });
  const { busy, error, run } = useAction(), w = ws.data;
  useEffect(() => { if (w) { document.title = `${w.name}, WireGuard portal`; } }, [w]);
  const admin = !!w && atLeast(w.role, "admin"), refresh = () => qc.invalidateQueries({ queryKey: ["ws", id] });
  const nav = w && <nav className="nav" aria-label="Workspace"><NavLink to={`/w/${id}`} className={({ isActive }) => (isActive && !/\/(rules|lists|import|audit|settings)$/.test(location.pathname) ? "active" : "")}>Peers</NavLink><NavLink to="rules">Firewall rules</NavLink><NavLink to="lists">Address lists</NavLink>{admin && <NavLink to="import">Import</NavLink>}<NavLink to="audit">Audit log</NavLink>{admin && <NavLink to="settings">Settings</NavLink>}</nav>;
  const s = st.data, blocked = /\/(settings|audit)$/.test(location.pathname);
  const empty: WorkspaceState = { fetchedAt: 0, stale: true, problem: null, pfsenseVersion: "", wireguardEnabled: true, tunnels: [], peers: [], rules: [], aliases: [], wireguardGroup: true, interfaces: [] };
  return (
    <>
      <Top current={w} nav={nav} />
      {s?.stale && <div className="banner"><Notice tone="error" action={<Button onClick={() => void st.refetch()} busy={st.isFetching}>Try again</Button>}>Showing what {w?.name} looked like at {new Date(s.fetchedAt).toLocaleTimeString()}. Editing is off until it answers. {s.problem?.message}</Notice></div>}
      {s && !s.stale && !s.wireguardEnabled && <div className="banner"><Notice tone="warn" action={admin && <Button busy={busy} onClick={() => void run(async () => { const r = await api.post<{ warnings: string[] }>(`${path}/wireguard/enable`); await refresh(); return r; }, "WireGuard is on")}>Turn on WireGuard</Button>}>WireGuard is turned off on {w?.name}, so no tunnel is running.{error && ` ${error}`}</Notice></div>}
      <main key={id}>
        {ws.error ? <Notice tone="error">{ws.error.message}</Notice> : !w ? <Loading what="workspace" />
          : st.error && !s && !blocked ? <div className="sheet empty"><h1>{w.name} cannot be read</h1><p>{st.error.message}</p><div className="row"><Button kind="primary" busy={st.isFetching} onClick={() => void st.refetch()}>Try again</Button>{admin && <Link className="btn" to="settings">Open settings</Link>}</div></div>
          : !s && !blocked ? <Loading what={`tunnels from ${w.name}`} />
          : <WsContext.Provider value={{ ws: w, state: s ?? empty, can: (r) => atLeast(w.role, r), editable: !!s && !s.stale, refresh, path }}><Outlet /></WsContext.Provider>}
      </main>
    </>
  );
}
