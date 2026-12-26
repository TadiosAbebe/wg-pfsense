import { useState } from "react";
import type { PeerView, RuleSpec } from "../../../shared/types.ts";
import { ago, api, bytes, host, keyPath, splitList, useWs } from "../api.ts";
import { Button, Confirm, Dialog, Notice, Switch, Text, useAction } from "../ui.tsx";
import { AccessEditor, clean, describe, modeOf, type Mode } from "./AccessEditor.tsx";
import { StateMark } from "./AddressMap.tsx";
import { ConfigView } from "./ConfigView.tsx";

type Open = "config" | "edit" | "access" | "remove" | "regenerate" | "key" | null;

/** Details in a popup. An action takes the popup's place, and closing it brings the details back. */
export function PeerDialog({ peer, onClose, onRekey }: { peer: PeerView; onClose: () => void; onRekey: (pk: string) => void }) {
  const { ws, path, can, editable, refresh, state } = useWs(), [open, setOpen] = useState<Open>(null), { busy, error, run } = useAction();
  const p = `${path}/peers/${keyPath(peer.publicKey)}`, name = peer.name || "Unnamed peer", op = can("operator"), close = () => setOpen(null);
  const tunnel = state.tunnels.find((t) => t.name === peer.tunnel);
  return (
    <>
      {!open && <Dialog light title={name} onClose={onClose}>
        <StateMark state={peer.status} />
        {op && <div className="row spread"><span>{peer.enabled ? "Can connect" : "Turned off, cannot connect"}</span>
          <Switch label={peer.enabled ? `Turn ${name} off` : `Turn ${name} on`} checked={peer.enabled} disabled={!editable || busy} onChange={(enabled) => void run(async () => { const r = await api.patch(p, { enabled }); await refresh(); return r; }, enabled ? `${name} is on` : `${name} is off`)} /></div>}
        {error && <Notice tone="error">{error}</Notice>}
        <dl className="kv">
          <dt>Address</dt><dd>{peer.allowedIps.map(host).join(", ") || "None"}</dd>
          <dt>Tunnel</dt><dd>{tunnel?.descr || peer.tunnel || "None"}</dd>
          <dt>Last seen</dt><dd>{ago(peer.latestHandshake)}</dd>
          {peer.remoteEndpoint && <><dt>From</dt><dd>{peer.remoteEndpoint}</dd></>}
          <dt>Received</dt><dd>{bytes(peer.rx)}</dd><dt>Sent</dt><dd>{bytes(peer.tx)}</dd>
          <dt>Public key</dt><dd className="mono">{peer.publicKey}</dd>
        </dl>
        {op && <div className="section stack">
          <h3>Client config</h3>
          {peer.hasClientKey ? <Button kind="primary" onClick={() => setOpen("config")}>Show QR code and download</Button>
            : <><p className="hint">The portal does not have this peer's private key, so it cannot make a config. pfSense never stores client keys.</p>
              <div className="row"><Button onClick={() => setOpen("key")}>Enter its key</Button><Button disabled={!editable} onClick={() => setOpen("regenerate")}>Make a new key</Button></div></>}
        </div>}
        <div className="section stack">
          <div className="row spread"><h3>Access: {describe(peer.rules, peer.openBy).toLowerCase()}</h3>{op && <Button kind="quiet" disabled={!editable || !!peer.rulesLocked} onClick={() => setOpen("access")}>Change access</Button>}</div>
          {peer.rulesLocked && <Notice>{peer.rulesLocked}</Notice>}
          {peer.warnings.map((w) => <Notice tone="warn" key={w}>{w}</Notice>)}
          {!peer.rules.length && peer.openBy && <p className="hint">The pfSense rule "{peer.openBy}" allows all of its traffic.</p>}
          {modeOf(peer.rules) !== "full" && peer.rules.length > 0 && <ul style={{ margin: 0, paddingLeft: "1.1rem" }}>{peer.rules.map((r, i) => <li key={i}><span className={`act-${r.action}`}>{r.action === "pass" ? "Allow" : "Block"}</span> {r.protocol === "any" ? "" : `${r.protocol.toUpperCase()} to `}{r.destination === "any" ? (i && i === peer.rules.length - 1 ? "everything else" : "anything") : r.destination}{r.port && ` port ${r.port}`}{r.descr && r.descr !== "Block everything else" && <span className="hint">{r.descr}</span>}</li>)}</ul>}
        </div>
        {op && <div className="section row"><Button disabled={!editable} onClick={() => setOpen("edit")}>Edit peer</Button>{peer.hasClientKey && <Button kind="quiet" disabled={!editable} onClick={() => setOpen("regenerate")}>Make a new key</Button>}<Button kind="quiet" className="remove" disabled={!editable} onClick={() => setOpen("remove")}>Remove peer</Button></div>}
      </Dialog>}

      {open === "config" && <Dialog title={`Config for ${name}`} onClose={close}><ConfigView publicKey={peer.publicKey} name={name} /></Dialog>}
      {open === "access" && <AccessDialog peer={peer} path={p} onClose={close} />}
      {open === "edit" && <EditPeer peer={peer} onClose={close} />}
      {open === "key" && <KeyDialog path={p} name={name} onClose={close} />}
      {open === "remove" && <Confirm title={`Remove ${name} from ${ws.name}?`} action="Remove peer" onClose={close} onConfirm={async () => { const r = await api.del(p); await refresh(); onClose(); return r; }}>
        <p>It is disconnected at once, and its config stops working. {peer.rules.length > 0 && "Its access list is removed from pfSense too. "}This cannot be undone.</p></Confirm>}
      {open === "regenerate" && <Confirm title={`Make a new key for ${name}?`} action="Make a new key" onClose={close} onConfirm={async () => { const r = await api.post<{ publicKey: string; warnings: string[] }>(`${p}/regenerate`); await refresh(); onRekey(r.publicKey); return r; }}>
        <p>The peer on {ws.name} is disconnected until its owner installs the new config. The old config stops working.</p></Confirm>}
    </>
  );
}

function AccessDialog({ peer, path, onClose }: { peer: PeerView; path: string; onClose: () => void }) {
  const { ws, refresh } = useWs(), { busy, error, run } = useAction();
  const [v, set] = useState<{ mode: Mode; rules: RuleSpec[] }>({ mode: modeOf(peer.rules), rules: peer.rules });
  const name = peer.name || "this peer";
  return (
    <Dialog wide title={`Access for ${name} on ${ws.name}`} onClose={onClose}>
      <AccessEditor mode={v.mode} rules={v.rules} onChange={(mode, rules) => set({ mode, rules })} />
      <p className="hint">Connections that are already open can continue until they close or time out in pfSense.</p>
      {error && <Notice tone="error">{error}</Notice>}
      <footer><Button onClick={onClose}>Cancel</Button><Button kind="primary" busy={busy} onClick={() => void run(async () => { const r = await api.put(`${path}/rules`, clean(v.rules)); await refresh(); onClose(); return r; }, "Access saved")}>Save access</Button></footer>
    </Dialog>
  );
}

export function EditPeer({ peer, onClose }: { peer: PeerView; onClose: () => void }) {
  const { ws, path, refresh } = useWs(), { busy, error, run } = useAction();
  const [f, set] = useState({ name: peer.name, ips: peer.allowedIps.join(", "), endpoint: peer.endpoint ?? "", port: peer.port?.toString() ?? "", keepalive: peer.keepalive?.toString() ?? "", dns: peer.dns?.join(", ") ?? "", routes: peer.clientRoutes?.join(", ") ?? "", mtu: peer.mtu?.toString() ?? "" });
  const on = (k: keyof typeof f) => (v: string) => set({ ...f, [k]: v });
  const orNull = (s: string) => (splitList(s).length ? splitList(s) : null);
  const save = () => run(async () => {
    const r = await api.patch(`${path}/peers/${keyPath(peer.publicKey)}`, {
      name: f.name, allowedIps: splitList(f.ips), endpoint: f.endpoint || null, port: f.endpoint && f.port ? Number(f.port) : null, keepalive: f.keepalive ? Number(f.keepalive) : null,
      dns: orNull(f.dns), clientRoutes: orNull(f.routes), mtu: f.mtu ? Number(f.mtu) : null,
    });
    await refresh(); onClose(); return r;
  }, "Peer saved");
  return (
    <Dialog wide title={`Edit ${peer.name || "peer"} on ${ws.name}`} onClose={onClose}>
      <form onSubmit={(e) => { e.preventDefault(); void save(); }}>
        <Text label="Name" required value={f.name} onValue={on("name")} />
        <Text label="Allowed addresses" hint="The peer's own address, plus any networks behind it. Its access list follows a change here." value={f.ips} onValue={on("ips")} />
        <h3>Client config</h3>
        <div className="pair"><Text label="DNS servers" hint={`Empty uses the default${ws.dns.length ? `: ${ws.dns.join(", ")}` : ""}.`} value={f.dns} onValue={on("dns")} /><Text label="Client routes" hint="What the client sends into the tunnel. Empty uses the default." value={f.routes} onValue={on("routes")} /><Text label="MTU" inputMode="numeric" placeholder="Automatic" value={f.mtu} onValue={on("mtu")} /></div>
        <details open={!!peer.endpoint}><summary>Connection from pfSense to the peer</summary>
          <div className="pair"><Text label="Peer's fixed address" hint="Leave empty for phones and laptops." value={f.endpoint} onValue={on("endpoint")} /><Text label="Port" inputMode="numeric" placeholder="51820" value={f.port} onValue={on("port")} /><Text label="Keepalive from pfSense (seconds)" inputMode="numeric" placeholder="Off" value={f.keepalive} onValue={on("keepalive")} /></div></details>
        {peer.hasClientKey && <p className="hint">After changing addresses or client config settings, give the peer its new config.</p>}
        {error && <Notice tone="error">{error}</Notice>}
        <footer><Button onClick={onClose}>Cancel</Button><Button kind="primary" type="submit" busy={busy}>Save peer</Button></footer>
      </form>
    </Dialog>
  );
}

function KeyDialog({ path, name, onClose }: { path: string; name: string; onClose: () => void }) {
  const { refresh } = useWs(), { busy, error, run } = useAction(), [k, setK] = useState(""), [psk, setPsk] = useState("");
  return (
    <Dialog title={`Enter the key for ${name}`} onClose={onClose}>
      <form onSubmit={(e) => { e.preventDefault(); void run(async () => { await api.put(`${path}/key`, { privateKey: k, psk: psk || null }); await refresh(); onClose(); }, "Key stored"); }}>
        <p>Copy both from the client's existing config. The portal checks that the key belongs to this peer and stores it encrypted.</p>
        <Text label="Private key" required className="mono" autoComplete="off" value={k} onValue={setK} />
        <Text label="Pre-shared key" hint="Leave empty if the config has no PresharedKey line." className="mono" autoComplete="off" value={psk} onValue={setPsk} />
        {error && <Notice tone="error">{error}</Notice>}
        <footer><Button onClick={onClose}>Cancel</Button><Button kind="primary" type="submit" busy={busy}>Store key</Button></footer>
      </form>
    </Dialog>
  );
}
