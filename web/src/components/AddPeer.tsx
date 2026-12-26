import { useState } from "react";
import { Link } from "react-router-dom";
import type { RuleSpec, TunnelView } from "../../../shared/types.ts";
import { api, host, splitList, useWs } from "../api.ts";
import { Button, Dialog, Field, Notice, Text, useAction } from "../ui.tsx";
import { AccessEditor, clean, FULL, type Mode } from "./AccessEditor.tsx";
import { ConfigView } from "./ConfigView.tsx";

/** Without a tunnel, the form asks which one. */
export function AddPeer({ tunnel: fixed, address, onClose, onAdded }: { tunnel?: TunnelView; address: string | null; onClose: () => void; onAdded: (pk: string) => void }) {
  const { ws, state, path, refresh } = useWs(), { busy, error, run } = useAction(), [picked, pick] = useState("");
  const tunnel = fixed ?? state.tunnels.find((t) => t.name === picked) ?? state.tunnels[0]!;
  const [f, set] = useState({ name: "", ips: address ? `${address}/32` : "", publicKey: "", dns: "", routes: "", endpoint: "", port: "", keepalive: "", mtu: "" });
  const [access, setAccess] = useState<{ mode: Mode; rules: RuleSpec[] }>({ mode: "full", rules: [FULL] });
  const [made, setMade] = useState<{ publicKey: string; allowedIps: string[]; hasClientKey: boolean } | null>(null);
  const on = (k: keyof typeof f) => (v: string) => set({ ...f, [k]: v });
  const num = (s: string) => (s ? Number(s) : undefined), lst = (s: string) => (splitList(s).length ? splitList(s) : undefined);
  const noEndpoint = !ws.endpointHost && !tunnel.endpointHost;

  if (made) return (
    <Dialog title={`${f.name} is ready`} onClose={onClose}>
      <p>Added to {tunnel.descr || tunnel.name} on {ws.name} with the address {made.allowedIps.map(host).join(", ")}.</p>
      {!made.hasClientKey ? <Notice>You supplied the public key, so its owner already has the private key and makes their own config.</Notice>
        : noEndpoint ? <Notice tone="warn" action={<Link to={`/w/${ws.id}/settings`}>Open settings</Link>}>Set the public address clients connect to. The QR code and download work after that.</Notice>
        : <ConfigView publicKey={made.publicKey} name={f.name} />}
      <footer><Button kind="primary" onClick={onClose}>Done</Button></footer>
    </Dialog>
  );
  const submit = () => run(async () => {
    const r = await api.post<{ publicKey: string; allowedIps: string[]; hasClientKey: boolean; warnings: string[] }>(`${path}/peers`, {
      tunnel: tunnel.name, name: f.name, rules: tunnel.rulesOn ? clean(access.rules) : [], allowedIps: lst(f.ips), publicKey: f.publicKey || undefined, dns: lst(f.dns), clientRoutes: lst(f.routes),
      endpoint: f.endpoint || undefined, port: num(f.port), keepalive: num(f.keepalive), mtu: num(f.mtu),
    });
    onAdded(r.publicKey);
    await refresh(); setMade(r); return r;
  });
  return (
    <Dialog wide title={fixed ? `Add a peer to ${fixed.descr || fixed.name} on ${ws.name}` : `Add a peer on ${ws.name}`} onClose={onClose}>
      <form onSubmit={(e) => { e.preventDefault(); void submit(); }}>
        <Text label="Name" required autoFocus placeholder="Sara's laptop" hint={address ? `Uses the address ${address}.` : "Gets the next free address and its own keys."} value={f.name} onValue={on("name")} />
        {!fixed && <Field label="Tunnel">{(p) => <select {...p} value={tunnel.name} onChange={(e) => pick(e.target.value)}>{state.tunnels.map((t) => <option key={t.name} value={t.name}>{t.descr || t.name}</option>)}</select>}</Field>}
        {tunnel.rulesOn ? <details><summary>Access: {access.mode === "full" ? "everything" : access.mode === "none" ? "no access list" : access.mode === "selected" ? "selected networks" : "custom rules"}</summary><AccessEditor mode={access.mode} rules={access.rules} onChange={(mode, rules) => setAccess({ mode, rules })} /></details>
          : <Notice tone="warn">pfSense has no place for this tunnel's rules, so this peer gets no access list. Assign the tunnel to an interface in pfSense, or include it in the WireGuard interface group.</Notice>}
        <details><summary>Advanced</summary><div className="pair">
          <Text label="Allowed addresses" hint="Empty picks the next free one. Add networks behind the peer here." placeholder="Next free" value={f.ips} onValue={on("ips")} />
          <Text label="Public key" hint="Only if the peer made its own keys." className="mono" value={f.publicKey} onValue={on("publicKey")} />
          <Text label="DNS servers" placeholder={ws.dns.join(", ") || "None"} value={f.dns} onValue={on("dns")} />
          <Text label="Client routes" hint="What the client sends into the tunnel." placeholder={ws.clientRoutes.join(", ")} value={f.routes} onValue={on("routes")} />
          <Text label="Peer's fixed address" hint="Leave empty for phones and laptops." value={f.endpoint} onValue={on("endpoint")} />
          <Text label="Peer's port" inputMode="numeric" placeholder="51820" value={f.port} onValue={on("port")} />
          <Text label="Keepalive from pfSense (seconds)" inputMode="numeric" placeholder="Off" value={f.keepalive} onValue={on("keepalive")} />
          <Text label="Client MTU" inputMode="numeric" placeholder="Automatic" value={f.mtu} onValue={on("mtu")} />
        </div></details>
        {error && <Notice tone="error">{error}</Notice>}
        <footer><Button onClick={onClose}>Cancel</Button><Button kind="primary" type="submit" busy={busy}>Add peer</Button></footer>
      </form>
    </Dialog>
  );
}
