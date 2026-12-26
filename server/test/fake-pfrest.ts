/**
 * A stand-in for pfSense with the REST API package. It copies the behaviour the portal must cope with:
 * array-index ids that shift, hidden secrets, interfaces shown by description, second-resolution trackers,
 * disabled-by-default peers, and changes that stay pending until applied.
 */
import { createHash } from "node:crypto";
import { createServer, type Server } from "node:https";
import { testCert } from "./cert.ts";
import { derivePublicKey, generatePrivateKey } from "../src/crypto/wg.ts";

type Json = Record<string, any>;
export interface FakeState {
  version: string; settings: Json; api: Json; tunnels: Json[]; peers: Json[]; rules: Json[]; interfaces: Json[]; aliases: Json[];
  handshakes: Record<string, { ago: number; endpoint: string; rx: number; tx: number }>;
}
export interface Fake {
  url: string; state: FakeState; key: string; applied: { wireguard: number; firewall: number }; log: string[];
  fail: (match: (method: string, path: string, body: any) => boolean, status?: number, message?: string) => void; clearFailures: () => void;
  packageRemoved: boolean; keyHash: string | null; neverApply: boolean; activePeers: () => string[]; close: () => Promise<void>;
}

export function baseState(): FakeState {
  return {
    version: "2.9.0-RELEASE", settings: { enable: true, interface_group: "all" }, api: { represent_interfaces_as: "descr", expose_sensitive_fields: false },
    tunnels: [], peers: [], handshakes: {}, aliases: [{ name: "Servers", type: "network", descr: "Server networks", address: ["10.20.0.0/24"] }, { name: "WebPorts", type: "port", descr: "", address: ["80", "443"] }],
    interfaces: [
      { id: "wan", if: "vtnet0", enable: true, descr: "WAN", typev4: "static", ipaddr: "203.0.113.10", subnet: 24 },
      { id: "lan", if: "vtnet1", enable: true, descr: "LAN", typev4: "static", ipaddr: "192.168.1.1", subnet: 24 },
    ],
    rules: [rule({ type: "pass", interface: ["LAN"], source: "LAN", destination: "any", descr: "Default allow LAN to any" })],
  };
}
let seq = 1_600_000_000;
export function rule(r: Json): Json {
  return { ipprotocol: "inet", protocol: null, source_port: null, destination_port: null, descr: "", disabled: false, log: false, statetype: "keep state", floating: false, quick: false, gateway: null, tracker: seq++, ...r };
}
export function tunnel(name: string, t: Json = {}): Json {
  const privatekey = t.privatekey ?? generatePrivateKey();
  return { name, enabled: true, descr: "", listenport: "51820", mtu: 1420, addresses: [], ...t, privatekey, publickey: derivePublicKey(privatekey) };
}
export function peer(tun: string, ip: string, t: Json = {}): Json & { _private: string } {
  const _private = t._private ?? generatePrivateKey();
  const [address, mask] = ip.split("/");
  return { enabled: true, tun, endpoint: null, port: "51820", descr: "", persistentkeepalive: null, presharedkey: "", allowedips: [{ address, mask: Number(mask ?? 32), descr: "" }], ...t, publickey: derivePublicKey(_private), _private };
}

export async function startFake(state: FakeState = baseState(), opts: { port?: number; key?: string } = {}): Promise<Fake> {
  const key = opts.key ?? "test-api-key-0123456789";
  const dirty = { wireguard: false, firewall: false };
  let running = new Set(state.peers.filter((p) => p.enabled).map((p) => p.publickey));
  const failures: { match: (m: string, p: string, b: any) => boolean; status: number; message: string }[] = [];
  const f: Fake = {
    url: "", state, key, applied: { wireguard: 0, firewall: 0 }, log: [], packageRemoved: false, keyHash: null, neverApply: false,
    fail: (match, status = 500, message = "Injected failure") => { failures.push({ match, status, message }); }, clearFailures: () => { failures.length = 0; },
    activePeers: () => [...running], close: () => new Promise((r) => { server.close(() => r()); server.closeAllConnections(); }),
  };
  class Rejected extends Error { constructor(readonly status: number, message: string) { super(message); } }
  const hide = (o: Json, i: number) => { const { privatekey, presharedkey, _private, ...rest } = o; return { id: i, ...rest }; };
  const iface = (r: Json) => {
    const ok = new Set([...state.interfaces.map((i) => i[state.api.represent_interfaces_as === "id" ? "id" : "descr"]), "any", ...(state.settings.interface_group === "none" ? [] : ["WireGuard"])]);
    for (const i of r.interface ?? []) if (!ok.has(i)) throw new Rejected(400, `Field \`interface\` must be one of [${[...ok]}], received \`${i}\`.`);
  };
  const collections: Record<string, { items: () => Json[]; dirty: "wireguard" | "firewall"; validate?: (n: Json, i: number) => void; defaults?: () => Json }> = {
    "/vpn/wireguard/tunnel": {
      items: () => state.tunnels, dirty: "wireguard",
      defaults: () => ({ enabled: true, descr: "", mtu: 1420, addresses: [], name: `tun_wg${[...Array(99).keys()].find((n) => !state.tunnels.some((t) => t.name === `tun_wg${n}`))}` }),
      validate: (t, i) => {
        if (!t.privatekey) throw new Rejected(400, "Field `privatekey` is required.");
        if (state.tunnels.some((x, j) => j !== i && String(x.listenport) === String(t.listenport))) throw new Rejected(400, "Field `listenport` must be unique.");
        t.publickey = derivePublicKey(t.privatekey);
      },
    },
    "/vpn/wireguard/peer": {
      items: () => state.peers, dirty: "wireguard",
      defaults: () => ({ enabled: false, tun: "unassigned", endpoint: null, port: "51820", descr: "", persistentkeepalive: null, presharedkey: "", allowedips: [] }),
      validate: (p, i) => { if (state.peers.some((x, j) => j !== i && x.publickey === p.publickey)) throw new Rejected(400, "Field `publickey` must be unique."); },
    },
    "/firewall/rule": {
      items: () => state.rules, dirty: "firewall", defaults: () => { const { tracker: _, ...d } = rule({}); return { ...d, tracker: Math.floor(Date.now() / 1000) }; },
      validate: (r) => { iface(r); if (!["tcp", "udp", "tcp/udp"].includes(r.protocol)) r.destination_port = null; },
    },
  };

  collections["/firewall/alias"] = {
    items: () => state.aliases, dirty: "firewall", defaults: () => ({ descr: "", address: [], detail: [] }),
    validate: (a, i) => {
      if (i >= 0 && a.name !== state.aliases[i]!.name) throw new Rejected(400, "Field `name` is not editable.");
      if (state.aliases.some((x, j) => j !== i && x.name === a.name)) throw new Rejected(400, "Field `name` must be unique.");
      for (const v of a.address) if (a.type !== "port" && /^[\d.:/]+$/.test(v) && v.includes("/") !== (a.type === "network")) throw new Rejected(400, `${a.type} alias 'address' value '${v}' is not valid.`);
      if ((a.detail ?? []).length > a.address.length) throw new Rejected(400, "Aliases cannot contain more 'detail' items than 'address' items.");
    },
  };

  const handle = (method: string, path: string, q: URLSearchParams, body: Json): any => {
    if (path === "/system/version") return { version: state.version };
    if (path === "/system/restapi/settings") return state.api;
    if (path === "/interfaces") return state.interfaces;
    if (path === "/firewall/aliases") return state.aliases.map(hide);
    if (path === "/vpn/wireguard/settings") { if (method === "PATCH") { Object.assign(state.settings, body); dirty.wireguard = true; } return state.settings; }
    if (path === "/status/wireguard/tunnels") {
      return state.tunnels.map((t) => ({
        name: t.name, status: t.enabled && state.settings.enable ? "up" : "down",
        peers: state.peers.filter((p) => p.tun === t.name && running.has(p.publickey)).map((p) => {
          const h = state.handshakes[p.publickey];
          return { public_key: p.publickey, endpoint: h?.endpoint ?? "(none)", latest_handshake: h ? Math.floor(Date.now() / 1000) - h.ago : 0, transfer_rx: h?.rx ?? 0, transfer_tx: h?.tx ?? 0 };
        }),
      }));
    }
    const sub = path === "/vpn/wireguard/apply" ? "wireguard" as const : path === "/firewall/apply" ? "firewall" as const : null;
    if (sub) {
      if (method === "POST" && !f.neverApply) {
        setTimeout(() => { dirty[sub] = false; f.applied[sub]++; if (sub === "wireguard") running = new Set(state.peers.filter((p) => p.enabled).map((p) => p.publickey)); }, 20);
      }
      return { applied: !dirty[sub] };
    }
    if (path.endsWith("s") && collections[path.slice(0, -1)]) return collections[path.slice(0, -1)]!.items().map(hide);
    const c = collections[path];
    if (!c) return undefined;
    const items = c.items();
    if (method === "POST") {
      const { placement, ...data } = body, item = { ...c.defaults?.(), ...structuredClone(data) };
      c.validate?.(item, -1);
      const at = placement === undefined ? items.length : Math.min(placement, items.length);
      items.splice(at, 0, item); dirty[c.dirty] = true;
      return hide(item, at);
    }
    const id = Number(method === "DELETE" ? q.get("id") : body.id);
    if (!items[id]) throw new Rejected(404, "Object with the requested ID was not found.");
    if (method === "PATCH") {
      const { id: _, placement, ...data } = body, next = { ...items[id], ...structuredClone(data) };
      c.validate?.(next, id); items[id] = next; dirty[c.dirty] = true;
      if (placement !== undefined) { items.splice(id, 1); items.splice(placement, 0, next); }
      return hide(next, id);
    }
    if (method === "DELETE") { const [x] = items.splice(id, 1); dirty[c.dirty] = true; return hide(x!, id); }
  };

  const server: Server = createServer(testCert(), (req, res) => {
    let raw = "";
    req.on("data", (d) => { raw += d; });
    req.on("end", () => {
      const u = new URL(req.url!, "http://x"), path = u.pathname.replace(/^\/api\/v2/, ""), method = req.method!;
      const send = (status: number, data: any, message = "") => { res.writeHead(status, { "content-type": "application/json" }); res.end(JSON.stringify({ code: status, response_id: status < 300 ? "SUCCESS" : "ERR", message, data })); };
      if (f.packageRemoved) { res.writeHead(404, { "content-type": "text/html" }); return void res.end("<html>404 Not Found</html>"); }
      const sent = String(req.headers["x-api-key"]);
      if (sent !== key && createHash("sha256").update(sent).digest("hex") !== f.keyHash) return send(401, [], "Authentication failed.");
      const body = raw ? JSON.parse(raw) : {};
      if (method !== "GET") f.log.push(`${method} ${path}`);
      const bad = failures.find((x) => x.match(method, path, body));
      if (bad) return send(bad.status, [], bad.message);
      try { const d = handle(method, path, u.searchParams, body); if (d === undefined) send(404, [], "Unknown endpoint"); else send(200, d); }
      catch (e: any) { send(e instanceof Rejected ? e.status : 500, [], e.message); }
    });
  });
  await new Promise<void>((r) => server.listen(opts.port ?? 0, "127.0.0.1", r));
  f.url = `https://127.0.0.1:${(server.address() as any).port}`;
  return f;
}
