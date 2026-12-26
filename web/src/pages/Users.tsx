import { useQuery } from "@tanstack/react-query";
import { useState } from "react";
import type { UserView, WorkspaceRole } from "../../../shared/types.ts";
import { api, qc, useSession, useWorkspaces } from "../api.ts";
import { Button, Check, Confirm, Dialog, Loading, Notice, Text, useAction } from "../ui.tsx";

const ROLES: Record<WorkspaceRole, string> = { readonly: "Read-only", operator: "Operator", admin: "Admin" };
const reload = () => qc.invalidateQueries({ queryKey: ["users"] });
export function Users() {
  const { data, error } = useQuery({ queryKey: ["users"], queryFn: () => api.get<UserView[]>("/users") }), { data: ws } = useWorkspaces(), { data: s } = useSession();
  const [edit, setEdit] = useState<UserView | "new" | null>(null), [remove, setRemove] = useState<UserView | null>(null);
  if (error) return <Notice tone="error">{error.message}</Notice>;
  if (!data) return <Loading what="users" />;
  return (
    <>
      <div className="row spread"><h1>Users</h1><Button kind="primary" onClick={() => setEdit("new")}>Add user</Button></div>
      <section className="sheet table-wrap"><table className="fold"><thead><tr><th>Username</th><th>Access</th><th>Two-factor</th><th /></tr></thead><tbody>{data.map((u) => (
        <tr key={u.id}><td><strong>{u.username}</strong>{u.disabled && <span className="muted"> (off)</span>}</td>
          <td className="wide-s">{u.isOwner ? "Portal owner" : u.memberships.map((m) => `${ws?.find((w) => w.id === m.workspaceId)?.name ?? "?"}: ${ROLES[m.role]}`).join(", ") || "None"}</td><td data-l="Two-factor">{u.totpEnabled ? "On" : "Off"}</td>
          <td className="num"><Button kind="quiet" aria-label={`Edit ${u.username}`} onClick={() => setEdit(u)}>Edit</Button>{u.id !== s?.user?.id && <Button kind="quiet" className="remove" aria-label={`Remove ${u.username}`} onClick={() => setRemove(u)}>Remove</Button>}</td></tr>))}</tbody></table></section>
      {edit && <UserDialog user={edit === "new" ? null : edit} onClose={() => setEdit(null)} />}
      {remove && <Confirm title={`Remove ${remove.username}?`} action="Remove user" onClose={() => setRemove(null)} onConfirm={async () => { await api.del(`/users/${remove.id}`); await reload(); }}><p>They are signed out at once. Their entries stay in the audit log.</p></Confirm>}
    </>
  );
}
function UserDialog({ user: u, onClose }: { user: UserView | null; onClose: () => void }) {
  const { data: ws } = useWorkspaces(), { busy, error, run } = useAction();
  const [username, setName] = useState(u?.username ?? ""), [password, setPw] = useState(""), [isOwner, setOwner] = useState(u?.isOwner ?? false), [disabled, setOff] = useState(u?.disabled ?? false), [reset, setReset] = useState(false);
  const [roles, setRoles] = useState<Record<number, WorkspaceRole | "">>(Object.fromEntries(u?.memberships.map((m) => [m.workspaceId, m.role]) ?? []));
  const memberships = Object.entries(roles).filter(([, r]) => r).map(([id, role]) => ({ workspaceId: Number(id), role }));
  return (
    <Dialog title={u ? `Edit ${u.username}` : "Add a user"} onClose={onClose}>
      <form onSubmit={(e) => { e.preventDefault(); void run(async () => { await (u ? api.patch(`/users/${u.id}`, { isOwner, disabled, memberships, ...(password && { password }), ...(reset && { resetTotp: true }) }) : api.post("/users", { username, password, isOwner, memberships })); await reload(); onClose(); }, u ? "User saved" : "User added"); }}>
        {!u && <Text label="Username" required autoComplete="off" value={username} onValue={setName} />}
        <Text label={u ? "New password" : "Password"} required={!u} type="password" autoComplete="new-password" hint={u ? "Leave empty to keep the current one. Setting one signs them out." : "At least 12 characters. They can change it after signing in."} value={password} onValue={setPw} />
        <Check label="Portal owner" hint="Manages users and workspaces, and can do everything on every firewall." checked={isOwner} onChange={setOwner} />
        {!isOwner && <fieldset><legend>Workspaces</legend>{!ws?.length && <p className="hint">There are no workspaces yet.</p>}{ws?.map((w) => <div className="row spread" key={w.id} style={{ padding: ".3rem 0" }}><span>{w.name}</span><select aria-label={`Role in ${w.name}`} style={{ width: "auto" }} value={roles[w.id] ?? ""} onChange={(e) => setRoles({ ...roles, [w.id]: e.target.value as WorkspaceRole | "" })}><option value="">No access</option>{Object.entries(ROLES).map(([k, n]) => <option key={k} value={k}>{n}</option>)}</select></div>)}
          <p className="hint">Read-only sees status. Operators manage peers, configs and access. Admins also manage tunnels, import and defaults.</p></fieldset>}
        {u && <Check label="Account is off" hint="Signs them out and blocks sign-in." checked={disabled} onChange={setOff} />}
        {u?.totpEnabled && <Check label="Turn off two-factor sign-in" hint="Use this if they lost their phone and recovery codes." checked={reset} onChange={setReset} />}
        {error && <Notice tone="error">{error}</Notice>}
        <footer><Button onClick={onClose}>Cancel</Button><Button kind="primary" type="submit" busy={busy}>{u ? "Save user" : "Add user"}</Button></footer>
      </form>
    </Dialog>
  );
}
