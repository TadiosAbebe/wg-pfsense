import { randomInt } from "node:crypto";
import { Agent, request } from "undici";
import { AppError } from "../errors.ts";
import type { ConnectionCheck } from "../../../shared/types.ts";
import { formatCidr, parseCidr } from "../../../shared/ip.ts";
import type {
  FirewallBackend, FwAlias, FwConfig, FwInterface, FwPeer, FwRule, FwTunnel, FwTunnelStatus, NewRule, PeerInput, TunnelInput,
} from "./types.ts";

type Json = Record<string, any>;
export interface PfrestOptions { url: string; apiKey: string; ca?: string | null; timeoutMs?: number; applyTimeoutMs?: number }

const TLS_CODES = /CERT|SELF_SIGNED|UNABLE_TO|ALTNAME|ERR_TLS|SSL/;
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));
const PACKAGE_HINT = "pfSense answered, but its REST API is not there. pfSense removes the REST API package during system updates; use Repair connection in the workspace's settings, or install the build that matches your pfSense version.";

export class PfrestBackend implements FirewallBackend {
  private readonly agent: Agent;
  private readonly base: string;
  private representedAs: "id" | "if" | "descr" = "descr";
  private interfaces: FwInterface[] = [];

  constructor(private readonly o: PfrestOptions) {
    this.base = o.url.replace(/\/+$/, "");
    this.agent = new Agent({
      connect: { timeout: 6000, ...(o.ca ? { ca: o.ca } : {}) },
      connections: 4, headersTimeout: o.timeoutMs ?? 20_000, bodyTimeout: o.timeoutMs ?? 20_000,
    });
  }

  close() { return this.agent.close(); }

  private async call(method: "GET" | "POST" | "PATCH" | "DELETE", path: string, body?: Json, query?: Json): Promise<any> {
    let status: number, text: string;
    try {
      const res = await request(`${this.base}/api/v2${path}`, {
        method, query, dispatcher: this.agent,
        headers: { "x-api-key": this.o.apiKey, accept: "application/json", ...(body ? { "content-type": "application/json" } : {}) },
        body: body ? JSON.stringify(body) : undefined,
      });
      status = res.statusCode;
      text = await res.body.text();
    } catch (e: any) {
      const code = String(e?.code ?? e?.cause?.code ?? "");
      if (/ALTNAME/.test(code)) {
        throw new AppError("fw_tls", `The firewall's certificate is not valid for the address ${new URL(this.base).hostname}. Use a name that is in the certificate, or give pfSense a certificate that lists this address.`);
      }
      if (/EXPIRED/.test(code)) throw new AppError("fw_tls", "The firewall's certificate has expired. Use Repair connection in this workspace's settings, or renew it in pfSense.");
      if (TLS_CODES.test(code)) {
        throw new AppError("fw_tls", `The firewall's certificate could not be verified (${code}). Add the CA that signed it to this workspace's connection.`);
      }
      throw new AppError("fw_unreachable", `The firewall did not respond at ${this.base}${code ? ` (${code})` : ""}. Check the address, and that the portal is allowed to reach it.`);
    }
    let json: Json;
    try { json = JSON.parse(text); } catch { throw new AppError("fw_package_missing", PACKAGE_HINT); }
    if (status < 300) return json.data;
    const msg = String(json.message ?? "").slice(0, 400);
    if (status === 401) throw new AppError("fw_auth", "The firewall refused the API key. Check that the key exists and that API key authentication is turned on in System > REST API.");
    if (status === 403) throw new AppError("fw_forbidden", `The API key's user is not allowed to ${method} ${path}. Use Repair connection in the workspace's settings to add it, or give that user the matching privilege in pfSense.`);
    if (status === 424) throw new AppError("fw_package_missing", "The WireGuard package is not installed on this firewall.");
    if (status === 404 && !json.response_id) throw new AppError("fw_package_missing", PACKAGE_HINT);
    if (status === 400 || status === 404 || status === 409 || status === 422) throw new AppError("fw_rejected", `pfSense rejected the change: ${msg}`);
    throw new AppError("fw_error", `pfSense returned an error (${status}): ${msg}`);
  }
  private list = async (path: string): Promise<Json[]> => {
    const d = await this.call("GET", path, undefined, { limit: 0 });
    return Array.isArray(d) ? d : Object.values(d ?? {});
  };

  // ---- interface naming: pfrest shows interfaces by description, id or device depending on a setting ----

  private toId(value: string): string {
    const m = /^(!?)(.*?)(:ip)?$/.exec(value)!;
    const hit = this.interfaces.find((i) => this.shown(i) === m[2]) ?? this.interfaces.find((i) => i.id === m[2]);
    return hit ? `${m[1]}${hit.id}${m[3] ?? ""}` : value;
  }
  private fromId(value: string): string {
    const m = /^(!?)(.*?)(:ip)?$/.exec(value)!;
    const hit = this.interfaces.find((i) => i.id === m[2]);
    return hit ? `${m[1]}${this.shown(hit)}${m[3] ?? ""}` : value;
  }
  private shown(i: FwInterface) {
    return this.representedAs === "id" ? i.id : this.representedAs === "if" ? i.device : i.descr;
  }

  // ---- reading ----

  private async loadInterfaces() {
    const [raw, settings] = await Promise.all([this.list("/interfaces"), this.call("GET", "/system/restapi/settings")]);
    this.representedAs = settings?.represent_interfaces_as ?? "descr";
    this.interfaces = raw.map((i) => ({
      id: String(i.id), device: String(i.if ?? ""), descr: String(i.descr || String(i.id).toUpperCase()), enabled: !!i.enable,
      addresses: [
        i.typev4 === "static" && i.ipaddr ? `${i.ipaddr}/${i.subnet}` : null,
        i.typev6 === "staticv6" && i.ipaddrv6 ? `${i.ipaddrv6}/${i.subnetv6}` : null,
      ].filter((a): a is string => a !== null),
    }));
    return this.interfaces;
  }

  private mapTunnel = (t: Json): FwTunnel => ({
    name: t.name, enabled: !!t.enabled, descr: t.descr ?? "", listenPort: Number(t.listenport) || 51820,
    publicKey: t.publickey ?? "", mtu: Number(t.mtu) || 1420, addresses: cidrs(t.addresses),
  });
  private mapPeer = (p: Json): FwPeer => ({
    publicKey: p.publickey, enabled: !!p.enabled, tunnel: !p.tun || p.tun === "unassigned" ? null : p.tun, descr: p.descr ?? "",
    endpoint: p.endpoint || null, port: p.endpoint && p.port ? Number(p.port) : null,
    keepalive: p.persistentkeepalive ? Number(p.persistentkeepalive) : null, allowedIps: cidrs(p.allowedips),
  });
  private mapRule = (r: Json): FwRule => {
    const extras: string[] = [];
    const flag = (on: unknown, name: string) => { if (on) extras.push(name); };
    flag(r.gateway, "gateway"); flag(r.sched, "schedule"); flag(r.source_port, "source port"); flag(r.dscp, "DSCP");
    flag(r.tag, "tag"); flag(r.dnpipe || r.pdnpipe, "limiter"); flag(r.defaultqueue || r.ackqueue, "queue");
    flag(r.tcp_flags_any || r.tcp_flags_set?.length || r.tcp_flags_out_of?.length, "TCP flags");
    flag(r.statetype && r.statetype !== "keep state", "state type"); flag(r.associated_rule_id, "linked NAT rule");
    flag(r.protocol === "icmp" && r.icmptype?.length && !r.icmptype.includes("any"), "ICMP types");
    return {
      tracker: Number(r.tracker), type: r.type, interfaces: [r.interface ?? []].flat().map((i: string) => this.toId(i)),
      floating: !!r.floating, quick: !!r.quick, ipprotocol: r.ipprotocol ?? "inet", protocol: r.protocol || null,
      source: this.toId(r.source ?? "any"), sourcePort: r.source_port || null,
      destination: this.toId(r.destination ?? "any"), destinationPort: r.destination_port || null,
      descr: r.descr ?? "", disabled: !!r.disabled, log: !!r.log, extras,
    };
  };

  async readConfig(): Promise<FwConfig> {
    const interfaces = await this.loadInterfaces();
    const [version, settings, tunnels, peers, rules, aliases] = await Promise.all([
      this.call("GET", "/system/version"), this.call("GET", "/vpn/wireguard/settings"), this.list("/vpn/wireguard/tunnels"),
      this.list("/vpn/wireguard/peers"), this.list("/firewall/rules"), this.list("/firewall/aliases"),
    ]);
    return {
      version: version?.version ?? "unknown",
      settings: { enabled: !!settings?.enable, interfaceGroup: settings?.interface_group ?? "all" },
      tunnels: tunnels.map(this.mapTunnel), peers: peers.map(this.mapPeer), rules: rules.map(this.mapRule), interfaces,
      aliases: aliases.map((a): FwAlias => ({ name: a.name, type: a.type, descr: a.descr ?? "", entries: aliasEntries(a) })),
    };
  }

  /** Uses the tunnels endpoint: pfrest's flat peer list drops peers when there is more than one tunnel. */
  async readStatus(): Promise<FwTunnelStatus[]> {
    return (await this.list("/status/wireguard/tunnels")).map((t) => ({
      name: t.name, up: t.status === "up",
      peers: (t.peers ?? []).map((p: Json) => ({
        publicKey: p.public_key, endpoint: p.endpoint && p.endpoint !== "(none)" ? p.endpoint : null,
        latestHandshake: unixTime(p.latest_handshake), rx: Number(p.transfer_rx) || 0, tx: Number(p.transfer_tx) || 0,
      })),
    }));
  }

  async check() {
    const out: ConnectionCheck[] = [];
    try {
      const v = await this.call("GET", "/system/version");
      out.push({ label: "Connection, certificate and API key", ok: true, detail: `pfSense ${v?.version ?? "version unknown"}` });
    } catch (e: any) {
      return [{ label: "Connection, certificate and API key", ok: false, detail: e.message as string, kind: e.kind }];
    }
    const probes: [string, string][] = [
      ["WireGuard settings", "/vpn/wireguard/settings"], ["WireGuard tunnels", "/vpn/wireguard/tunnels"], ["WireGuard peers", "/vpn/wireguard/peers"],
      ["WireGuard status", "/status/wireguard/tunnels"], ["WireGuard apply state", "/vpn/wireguard/apply"], ["Firewall rules", "/firewall/rules"],
      ["Firewall apply state", "/firewall/apply"], ["Firewall aliases", "/firewall/aliases"], ["Interfaces", "/interfaces"], ["REST API settings", "/system/restapi/settings"],
    ];
    out.push(...await Promise.all(probes.map(async ([label, path]) => {
      try {
        const d = await this.call("GET", path);
        if (path === "/vpn/wireguard/settings" && !d?.enable) return { label, ok: true, detail: "Readable. WireGuard is installed but turned off; you can turn it on from the workspace." };
        if (path === "/system/restapi/settings" && d?.expose_sensitive_fields) return { label, ok: true, detail: "Readable. Turn off \"Expose Sensitive Fields\" on pfSense; the portal does not need it." };
        return { label, ok: true, detail: "Readable" };
      } catch (e: any) { return { label, ok: false, detail: e.message as string }; }
    })));
    return out;
  }

  // ---- writing: ids are array positions, so each one is looked up immediately before use ----

  private async idOf(path: string, match: (o: Json) => boolean, what: string): Promise<number> {
    const hits = (await this.list(path)).filter(match);
    if (hits.length === 0) throw new AppError("not_found", `${what} no longer exists on the firewall.`);
    if (hits.length > 1) throw new AppError("conflict", `pfSense has more than one entry for ${what}. Resolve the duplicate in pfSense first.`);
    return Number(hits[0]!.id);
  }
  private peerId = (pk: string) => this.idOf("/vpn/wireguard/peers", (p) => p.publickey === pk, "This peer");
  private tunnelId = (n: string) => this.idOf("/vpn/wireguard/tunnels", (t) => t.name === n, `Tunnel ${n}`);
  private ruleId = (t: number) => this.idOf("/firewall/rules", (r) => Number(r.tracker) === t, "A firewall rule");

  async enableWireguard() { await this.call("PATCH", "/vpn/wireguard/settings", { enable: true }); }

  async createTunnel(t: TunnelInput & { privateKey: string }) {
    return (await this.call("POST", "/vpn/wireguard/tunnel", tunnelBody(t))).name as string;
  }
  async updateTunnel(name: string, patch: Partial<TunnelInput> & { privateKey?: string }) {
    await this.call("PATCH", "/vpn/wireguard/tunnel", { id: await this.tunnelId(name), ...tunnelBody(patch) });
  }
  async deleteTunnel(name: string) { await this.call("DELETE", "/vpn/wireguard/tunnel", undefined, { id: await this.tunnelId(name) }); }

  async createPeer(publicKey: string, p: PeerInput & { psk?: string }) {
    await this.call("POST", "/vpn/wireguard/peer", { publickey: publicKey, ...peerBody(p) });
  }
  async updatePeer(publicKey: string, patch: Partial<PeerInput> & { psk?: string; newPublicKey?: string }) {
    const body = peerBody(patch);
    if (patch.newPublicKey) body.publickey = patch.newPublicKey;
    await this.call("PATCH", "/vpn/wireguard/peer", { id: await this.peerId(publicKey), ...body });
  }
  async deletePeer(publicKey: string) { await this.call("DELETE", "/vpn/wireguard/peer", undefined, { id: await this.peerId(publicKey) }); }

  private ruleBody(r: Partial<NewRule>): Json {
    const b: Json = {};
    if (r.type !== undefined) b.type = r.type;
    if (r.interfaces !== undefined) b.interface = r.interfaces.map((i) => this.fromId(i));
    if (r.ipprotocol !== undefined) b.ipprotocol = r.ipprotocol;
    if (r.protocol !== undefined) b.protocol = r.protocol;
    if (r.source !== undefined) b.source = this.fromId(r.source);
    if (r.destination !== undefined) b.destination = this.fromId(r.destination);
    if (r.destinationPort !== undefined && (r.destinationPort !== null || r.protocol === undefined || ["tcp", "udp", "tcp/udp"].includes(r.protocol ?? ""))) b.destination_port = r.destinationPort;
    if (r.descr !== undefined) b.descr = r.descr;
    if (r.disabled !== undefined) b.disabled = r.disabled;
    if (r.log !== undefined) b.log = r.log;
    return b;
  }
  async createRule(r: NewRule, before: number | null) {
    const existing = await this.list("/firewall/rules");
    const used = new Set(existing.map((x) => Number(x.tracker)));
    let tracker: number;
    // pfrest would default to the current second, which collides when several rules are written quickly.
    do tracker = randomInt(1_000_000_000, 2_147_483_647); while (used.has(tracker));
    const body: Json = { ...this.ruleBody(r), tracker };
    if (before !== null) {
      const at = existing.findIndex((x) => Number(x.tracker) === before);
      if (at >= 0) body.placement = at;
    }
    await this.call("POST", "/firewall/rule", body);
    return tracker;
  }
  async updateRule(tracker: number, patch: Partial<NewRule>, place?: { before: number | null }) {
    const body: Json = { id: await this.ruleId(tracker), ...this.ruleBody(patch) };
    if (place) {
      const others = (await this.list("/firewall/rules")).filter((x) => Number(x.tracker) !== tracker); // pfrest counts positions without the moved rule
      const at = place.before === null ? -1 : others.findIndex((x) => Number(x.tracker) === place.before);
      body.placement = at < 0 ? others.length : at;
    }
    await this.call("PATCH", "/firewall/rule", body);
  }
  updateRuleDescr(tracker: number, descr: string) { return this.updateRule(tracker, { descr }); }
  async deleteRule(tracker: number) { await this.call("DELETE", "/firewall/rule", undefined, { id: await this.ruleId(tracker) }); }

  private aliasId = (n: string) => this.idOf("/firewall/aliases", (a) => a.name === n, `The list ${n}`);
  async createAlias(a: FwAlias) { await this.call("POST", "/firewall/alias", { name: a.name, ...aliasBody(a) }); }
  async updateAlias(name: string, patch: Partial<Omit<FwAlias, "name">>) { await this.call("PATCH", "/firewall/alias", { id: await this.aliasId(name), ...aliasBody(patch) }); }
  async deleteAlias(name: string) { await this.call("DELETE", "/firewall/alias", undefined, { id: await this.aliasId(name) }); }

  private async apply(path: string) {
    await this.call("POST", path, {});
    const until = Date.now() + (this.o.applyTimeoutMs ?? 25_000);
    for (let wait = 150; ; wait = Math.min(wait * 2, 2000)) {
      if ((await this.call("GET", path))?.applied) return true;
      if (Date.now() + wait > until) return false;
      await sleep(wait);
    }
  }
  applyWireguard() { return this.apply("/vpn/wireguard/apply"); }
  applyFirewall() { return this.apply("/firewall/apply"); }
}

function cidrs(rows: Json[] | null | undefined): string[] {
  return (rows ?? []).map((a) => {
    const c = parseCidr(`${a.address}/${a.mask}`);
    return c ? formatCidr(c) : `${a.address}/${a.mask}`;
  });
}
function aliasEntries(a: Json): FwAlias["entries"] {
  const notes = [a.detail ?? []].flat();
  return [a.address ?? []].flat().filter(Boolean).map((v: unknown, i: number) => ({ value: String(v), note: String(notes[i] ?? "") }));
}
function aliasBody(a: Partial<FwAlias>): Json {
  return {
    ...(a.type !== undefined && { type: a.type }), ...(a.descr !== undefined && { descr: a.descr }),
    ...(a.entries && { address: a.entries.map((e) => e.value), detail: a.entries.map((e) => e.note) }),
  };
}
function rows(list: string[]) {
  return list.map((s) => { const [address, mask] = s.split("/"); return { address, mask: Number(mask) }; });
}
function unixTime(v: unknown): number | null {
  if (v === null || v === undefined || v === "" || v === 0) return null;
  const n = Number(v);
  if (Number.isFinite(n)) return n > 0 ? n : null;
  const d = Date.parse(String(v));
  return Number.isNaN(d) ? null : Math.floor(d / 1000);
}
function tunnelBody(t: Partial<TunnelInput> & { privateKey?: string }): Json {
  const b: Json = {};
  if (t.enabled !== undefined) b.enabled = t.enabled;
  if (t.descr !== undefined) b.descr = t.descr;
  if (t.listenPort !== undefined) b.listenport = String(t.listenPort);
  if (t.mtu !== undefined) b.mtu = t.mtu;
  if (t.addresses !== undefined) b.addresses = rows(t.addresses);
  if (t.privateKey !== undefined) b.privatekey = t.privateKey;
  return b;
}
function peerBody(p: Partial<PeerInput> & { psk?: string }): Json {
  const b: Json = {};
  if (p.enabled !== undefined) b.enabled = p.enabled;
  if (p.tunnel !== undefined) b.tun = p.tunnel ?? "unassigned";
  if (p.descr !== undefined) b.descr = p.descr;
  if (p.endpoint !== undefined) b.endpoint = p.endpoint;
  if (p.port !== undefined && p.port !== null) b.port = String(p.port);
  if (p.keepalive !== undefined) b.persistentkeepalive = p.keepalive;
  if (p.allowedIps !== undefined) b.allowedips = rows(p.allowedIps);
  if (p.psk !== undefined) b.presharedkey = p.psk;
  return b;
}
