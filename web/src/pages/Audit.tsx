import { keepPreviousData, useInfiniteQuery, useQuery } from "@tanstack/react-query";
import { Fragment, useDeferredValue, useState, type ReactNode } from "react";
import { useParams, useSearchParams } from "react-router-dom";
import type { AuditEntry } from "../../../shared/types.ts";
import { api, atLeast, useWorkspaces } from "../api.ts";
import { Button, Loading, Notice, useAction } from "../ui.tsx";
import { jacket } from "./Shell.tsx";

const NAMES: Record<string, string> = {
  "peer.create": "Added peer", "peer.update": "Edited peer", "peer.enable": "Turned peer on", "peer.disable": "Turned peer off", "peer.remove": "Removed peer", "peer.rules": "Changed access", "peer.regenerate_key": "Made new peer key", "peer.supply_key": "Entered peer key",
  "peer.config_download": "Downloaded config", "peer.qr_view": "Viewed QR code", "tunnel.create": "Added tunnel", "tunnel.update": "Edited tunnel", "tunnel.remove": "Removed tunnel", "tunnel.regenerate_key": "Made new tunnel key", "wireguard.enable": "Turned on WireGuard",
  "rule.create": "Added firewall rule", "rule.update": "Edited firewall rule", "rule.remove": "Removed firewall rule", "alias.create": "Added address list", "alias.update": "Edited address list", "alias.remove": "Removed address list",
  "workspace.create": "Added workspace", "workspace.setup_start": "Made setup script", "workspace.repair": "Repaired connection", "workspace.update": "Changed connection", "workspace.defaults": "Changed defaults", "workspace.remove": "Removed workspace", "workspace.import": "Imported", "user.create": "Added user", "user.update": "Edited user", "user.remove": "Removed user",
  "account.sign_in": "Signed in", "account.password_change": "Changed password", "account.two_factor_on": "Turned on two-factor", "account.two_factor_off": "Turned off two-factor", "portal.setup": "Set up portal",
};
const PERIODS = [["1", "Today"], ["7", "Last 7 days"], ["30", "Last 30 days"], ["90", "Last 90 days"]] as const;
const midnight = (daysAgo: number) => { const d = new Date(); d.setHours(0, 0, 0, 0); d.setDate(d.getDate() - daysAgo); return d.getTime(); };
const day = (at: number) => at >= midnight(0) ? "Today" : at >= midnight(1) ? "Yesterday" : new Date(at).toLocaleDateString(undefined, { weekday: "long", day: "numeric", month: "long", year: "numeric" });
/** Kinds of entry that never belong to a workspace. */
const outside = (action: string) => action === "user." || action === "account.";

/** One log: inside a workspace it is limited to that workspace, elsewhere the owner chooses. */
export function AuditPage() {
  const { id } = useParams(), base = id ? `/workspaces/${id}` : "", { data: list } = useWorkspaces(), { busy, error: dlError, run } = useAction();
  const [params, setParams] = useSearchParams(), [q, setQ] = useState(""), dq = useDeferredValue(q), [open, setOpen] = useState<ReadonlySet<number>>(new Set());
  const get = (k: string) => params.get(k) ?? "", workspace = id ? "" : get("workspace"), action = get("action"), result = get("result"), days = get("days");
  const set = (o: Record<string, string>) => setParams((p) => { for (const [k, v] of Object.entries(o)) if (v) p.set(k, v); else p.delete(k); return p; }, { replace: true });
  const { data: removed } = useQuery({ queryKey: ["audit", "removed"], queryFn: () => api.get<{ id: number; name: string }[]>("/audit/removed-workspaces"), enabled: !id });

  const args = (before = "") => new URLSearchParams(Object.entries({ q: dq, workspace, action, result, since: Number(days) > 0 ? String(midnight(Number(days) - 1)) : "", before }).filter(([, v]) => v)).toString();
  const log = useInfiniteQuery({
    queryKey: ["audit", base, dq, workspace, action, result, days], initialPageParam: "", placeholderData: keepPreviousData,
    queryFn: ({ pageParam }) => api.get<AuditEntry[]>(`${base}/audit?${args(pageParam)}`), getNextPageParam: (p) => (p.length === 100 ? String(p.at(-1)!.id) : undefined),
  });
  const rows = log.data?.pages.flat() ?? [], role = list?.find((w) => String(w.id) === id)?.role, filtered = !!(q || workspace || action || result || days);
  const showWs = !id && !workspace, cols = showWs ? 6 : 5, wsName = (n: unknown) => list?.find((w) => w.id === n)?.name ?? removed?.find((w) => w.id === n)?.name ?? `workspace ${n}`;
  const groups: { day: string; rows: AuditEntry[] }[] = [];
  for (const r of rows) { const d = day(r.at); if (groups.at(-1)?.day === d) groups.at(-1)!.rows.push(r); else groups.push({ day: d, rows: [r] }); }
  const toggle = (n: number) => setOpen((s) => { const next = new Set(s); if (!next.delete(n)) next.add(n); return next; });

  return (
    <>
      <div className="row spread"><h1>Audit log</h1><div className="row">
        {filtered && <Button kind="quiet" onClick={() => { setQ(""); set({ workspace: "", action: "", result: "", days: "" }); }}>Clear filters</Button>}
        {(!id || (role && atLeast(role, "admin"))) && <Button busy={busy} disabled={!rows.length} onClick={() => void run(() => api.download(`${base}/audit.csv?${args()}`))}>Export CSV</Button>}
      </div></div>
      <section className="sheet stack">
        <div className="filters audit-filters">
          <input type="search" aria-label="Find" placeholder="Find by user, target or IP" value={q} onChange={(e) => setQ(e.target.value)} />
          {!id && <select aria-label="Workspace" value={workspace} onChange={(e) => set({ workspace: e.target.value, ...(e.target.value && e.target.value !== "none" && outside(action) && { action: "" }) })}>
            <option value="">All workspaces</option>{list?.map((w) => <option key={w.id} value={w.id}>{w.name}</option>)}<option value="none">Portal only, no workspace</option>
            {!!removed?.length && <optgroup label="Removed">{removed.map((w) => <option key={w.id} value={w.id}>{w.name}</option>)}</optgroup>}
          </select>}
          <select aria-label="Action" value={action} onChange={(e) => set({ action: e.target.value })}><option value="">All actions</option><option value="peer.">Peers</option><option value="tunnel.">Tunnels</option><option value="rule.">Firewall rules</option><option value="alias.">Address lists</option><option value="workspace.">Workspaces</option>{!id && (!workspace || workspace === "none") && <><option value="user.">Users</option><option value="account.">Sign-in and accounts</option></>}</select>
          <select aria-label="Result" value={result} onChange={(e) => set({ result: e.target.value })}><option value="">Any result</option><option value="ok">Succeeded</option><option value="failed">Failed</option></select>
          <select aria-label="Date" value={days} onChange={(e) => set({ days: e.target.value })}><option value="">Any date</option>{PERIODS.map(([v, l]) => <option key={v} value={v}>{l}</option>)}</select>
        </div>
        {(log.error || dlError) && <Notice tone="error">{log.error?.message ?? dlError}</Notice>}
        {log.isLoading ? <Loading what="audit log" /> : !rows.length ? !log.error && <div className="empty"><p>{filtered ? "Nothing matches these filters." : "Changes made in the portal are listed here."}</p></div> :
          <div className="table-wrap" aria-busy={log.isPlaceholderData || undefined}><table className="fold top-cells audit">
            <thead><tr><th>Time</th><th>User</th><th>Action</th><th>Target</th>{showWs && <th>Workspace</th>}<th>IP address</th></tr></thead>
            {groups.map((g) => <tbody key={g.rows[0]!.id}>
              <tr className="day"><th colSpan={cols} scope="rowgroup">{g.day}</th></tr>
              {g.rows.map((r) => {
                const more = !!r.detail && Object.values(r.detail).some((v) => v !== null), shown = more && open.has(r.id), at = new Date(r.at), name = NAMES[r.action] ?? r.action, colour = list?.find((w) => w.id === r.workspaceId)?.colour;
                return (
                  <Fragment key={r.id}>
                    <tr className={`entry${shown ? " open" : ""}`}>
                      <td className="nowrap"><time dateTime={at.toISOString()} title={at.toLocaleString()}>{at.toLocaleTimeString()}</time></td><td>{r.username}</td>
                      <td className="wide-s">{more ? <button type="button" className="linkish expand" aria-expanded={shown} onClick={() => toggle(r.id)}>{name}</button> : <span className="plain">{name}</span>}{r.result === "failed" && <><span className="act-block"> failed</span>{r.error && <p className="why">{r.error}</p>}</>}</td>
                      <td className="wide-s target">{r.target === "-" ? "" : r.target}</td>
                      {showWs && <td>{r.workspaceName && <span className="ws" style={jacket(colour)}><span className="plug" />{r.workspaceName}</span>}</td>}<td>{r.ip}</td>
                    </tr>
                    {shown && <tr className="more"><td className="wide-s" colSpan={cols}><Detail d={r.detail!} wsName={wsName} /></td></tr>}
                  </Fragment>);
              })}
            </tbody>)}
          </table></div>}
        {log.hasNextPage && <div><Button busy={log.isFetchingNextPage} onClick={() => void log.fetchNextPage()}>Show older entries</Button></div>}
      </section>
    </>
  );
}

type Obj = Record<string, unknown>;
const isObj = (v: unknown): v is Obj => !!v && typeof v === "object" && !Array.isArray(v);
const LABELS: Record<string, string> = {
  descr: "Description", mtu: "MTU", dns: "DNS", url: "Address", allowedIps: "Allowed IPs", log: "Log matching traffic", before: "Placed above rule", tracker: "Rule ID", wanRule: "Open port on WAN",
  clientRoutes: "Networks sent through the tunnel", memberships: "Workspaces", after: "Change",
};
const label = (k: string) => LABELS[k] ?? k.replace(/([A-Z])/g, " $1").toLowerCase().replace(/^./, (c) => c.toUpperCase());
const VERBS: Record<string, string> = { pass: "Allow", block: "Block", reject: "Reject" };

/** A stored value as text a person can read. */
function say(v: unknown, wsName: (n: unknown) => string): string {
  const s = (x: unknown) => say(x, wsName);
  if (v === null || v === undefined || v === "" || (Array.isArray(v) && !v.length)) return "none";
  if (typeof v === "boolean") return v ? "yes" : "no";
  if (Array.isArray(v)) return v.map(s).join(", ");
  if (!isObj(v)) return String(v);
  if ("workspaceId" in v && "role" in v) return `${v.role} in ${wsName(v.workspaceId)}`;
  if ("action" in v && "destination" in v) return `${VERBS[String(v.action)] ?? v.action} ${v.protocol === "any" ? "" : `${v.protocol} `}to ${v.destination}${v.port ? ` port ${v.port}` : ""}${v.log ? ", logged" : ""}${v.descr ? ` (${v.descr})` : ""}`;
  if ("value" in v && "note" in v) return `${v.value}${v.note ? ` (${v.note})` : ""}`;
  return Object.entries(v).filter(([, x]) => x !== "" && x !== false && x !== null).map(([k, x]) => `${label(k)}: ${s(x)}`).join(", ");
}

function Detail({ d, wsName }: { d: Obj; wsName: (n: unknown) => string }) {
  const s = (v: unknown) => say(v, wsName), out: [string, ReactNode][] = [], lines = (v: unknown[]) => v.map((x, i) => <div key={i}>{s(x)}</div>);
  const value = (v: unknown) => (Array.isArray(v) && v.some(isObj) ? lines(v) : s(v));
  const change = (a: unknown, b: unknown): ReactNode => {
    if (!Array.isArray(a) || !Array.isArray(b)) return <><span className="was">{s(a)}</span> <span aria-hidden="true">→</span><span className="sr">changed to</span> {s(b)}</>;
    const was = a.map(s), now = b.map(s), gone = was.filter((x) => !now.includes(x)), added = now.filter((x) => !was.includes(x));
    if (!gone.length && !added.length) return <>Order changed: {lines(b)}</>;
    return <>{gone.map((x, i) => <div key={`g${i}`}><span className="act-block">Removed</span> {x}</div>)}{added.map((x, i) => <div key={`a${i}`}><span className="act-pass">Added</span> {x}</div>)}</>;
  };
  const diff = d.after !== undefined && d.after !== null;
  if (diff) {
    const { before, after } = d;
    if (isObj(after)) {
      for (const [k, v] of Object.entries(after)) {
        // Some fields are saved without their earlier value; those are listed as they were sent.
        if (!isObj(before) || !(k in before)) { if (v !== null) out.push([label(k), value(v)]); }
        else if (s(before[k]) !== s(v)) out.push([label(k), change(before[k], v)]);
      }
    } else if (s(before) !== s(after)) out.push(["Access", before == null ? value(after) : change(before, after)]);
    if (!out.length) out.push(["Change", "Saved with the same values"]);
  }
  for (const [k, v] of Object.entries(d)) if (v !== null && !(diff && (k === "before" || k === "after"))) out.push([label(k), value(v)]);
  return <dl className="kv">{out.map(([k, v]) => <Fragment key={k}><dt>{k}</dt><dd>{v}</dd></Fragment>)}</dl>;
}
