import { z } from "zod";
import { parseCidr, parseIp } from "./ip.ts";
import { WORKSPACE_COLOURS } from "./types.ts";

// Every string here can end up in a client config or a firewall description, so control characters are refused.
const line = (max: number) => z.string().trim().max(max).regex(/^[^\p{Cc}]*$/u, "Remove line breaks and control characters.");
const HOST = /^(?=.{1,253}$)[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$/;
const isHostName = (s: string) => parseIp(s) !== null || (HOST.test(s) && !/^[\d.]+$/.test(s));

export const name = line(60).min(1, "Enter a name.").refine((s) => !/\[wgp:/.test(s), "That text is reserved by the portal.");
export const host = z.string().trim().refine((s) => isHostName(s), "Enter a host name or IP address.");
const hostOrEmpty = z.union([z.literal(""), host]);
export const cidr = z.string().trim().refine((s) => parseCidr(s) !== null, "Enter an address such as 10.0.0.5/32.");
export const port = z.number().int().min(1).max(65535);
export const mtu = z.number().int().min(576).max(9000);
const dns = z.array(host).max(6);
const routes = z.array(cidr).min(1, "Enter at least one client route.").max(100);
export const wgKey = z.string().trim().regex(/^[A-Za-z0-9+/]{42}[AEIMQUYcgkosw048]=$/, "That is not a WireGuard key.");
export const password = z.string().min(12, "Use at least 12 characters.").max(200);
export const username = z.string().trim().regex(/^[A-Za-z0-9._@-]{2,60}$/, "Use letters, numbers and . _ @ - only.");
const colour = z.enum(WORKSPACE_COLOURS);
const url = z.string().trim().refine((s) => {
  try { const u = new URL(s); return u.protocol === "https:" && !u.username && u.pathname === "/" && !u.search; } catch { return false; }
}, "Enter the firewall's address, such as https://10.0.0.1.").transform((s) => new URL(s).origin);
const ca = z.string().trim().max(100_000).regex(/-----BEGIN CERTIFICATE-----/, "Paste a PEM certificate.").nullable();
const apiKey = z.string().trim().min(8).max(500).regex(/^[\x21-\x7e]+$/, "That does not look like an API key.");

const PORT = /^(\d{1,5})(:(\d{1,5}))?$/;
export const portSpec = z.string().trim().max(31).refine((s) => {
  if (s === "") return true;
  const m = PORT.exec(s);
  if (!m) return /^[A-Za-z_]\w{0,30}$/.test(s);
  const a = Number(m[1]), b = m[3] ? Number(m[3]) : a;
  return a >= 1 && b <= 65535 && a <= b;
}, "Enter a port, a range such as 8000:8100, or a port alias.");
const action = z.enum(["pass", "block", "reject"]), protocol = z.enum(["any", "tcp", "udp", "tcp/udp", "icmp"]);
const ruleAddress = z.string().trim().max(60).refine((s) => {
  const d = s.replace(/^!/, "");
  return s !== "!any" && (parseCidr(d) !== null || /^[A-Za-z_]\w{0,30}(:ip)?$/.test(d) || d === "(self)");
}, "Enter an address, a network such as 10.1.0.0/16, an alias, or any.");
const unmarked = (max: number) => line(max).refine((s) => !/\[wgp:/.test(s), "That text is reserved by the portal.");
export const ruleSpec = z.object({
  action, protocol, destination: ruleAddress, port: portSpec, log: z.boolean(), descr: unmarked(80),
}).refine((r) => !r.port || ["tcp", "udp", "tcp/udp"].includes(r.protocol), { message: "Ports need TCP or UDP.", path: ["port"] });
const ruleFields = z.object({
  action, protocol, source: ruleAddress, destination: ruleAddress, port: portSpec, log: z.boolean(), enabled: z.boolean(), descr: unmarked(200),
});
/** `before` is the tracker of the rule to go above, or null for last. Without it a new rule goes above the first catch-all. */
const before = z.number().int().nullable().optional();
export const newRule = ruleFields.extend({ interface: z.string().max(60), before })
  .refine((r) => !r.port || ["tcp", "udp", "tcp/udp"].includes(r.protocol), { message: "Ports need TCP or UDP.", path: ["port"] });
export const editRule = ruleFields.partial().extend({ before }).refine((r) => Object.keys(r).length > 0, "Nothing to change.");

const entries = z.array(z.object({
  value: z.string().trim().min(1).max(253).regex(/^\S+$/, "Enter one address or port per line."),
  note: line(200).refine((s) => !s.includes("||"), "Notes cannot contain ||."),
})).min(1, "Add at least one entry.").max(5000);
export const newAlias = z.object({
  name: z.string().trim().regex(/^(?!pkg_)[A-Za-z_]\w{0,30}$/, "Use up to 31 letters, numbers and _ for the name, starting with a letter."),
  kind: z.enum(["address", "port"]), descr: line(200), entries,
});
export const editAlias = z.object({ descr: line(200), entries }).partial().refine((a) => Object.keys(a).length > 0, "Nothing to change.");
export const ruleSpecs = z.array(ruleSpec).max(50);

export const login = z.object({ username: z.string().max(100), password: z.string().max(200), code: z.string().max(20).optional() });
export const setup = z.object({ token: z.string().max(100), username, password });
export const changePassword = z.object({ current: z.string().max(200), password });
export const totpCode = z.object({ code: z.string().max(20) });
export const passwordOnly = z.object({ password: z.string().max(200) });

export const connection = z.object({ url, apiKey, ca });
export const newWorkspace = connection.extend({ name, colour, endpointHost: hostOrEmpty });
export const newSetup = z.object({ name, colour, url, endpointHost: hostOrEmpty });
export const setupCode = z.object({ code: z.string().max(200_000) });
export const testConnection = connection.extend({ apiKey: apiKey.optional(), workspaceId: z.number().int().optional() });
export const editWorkspace = z.object({ name, colour, url, apiKey, ca }).partial();
export const workspaceDefaults = z.object({ endpointHost: hostOrEmpty, dns, clientRoutes: routes, keepalive: z.number().int().min(0).max(65535) }).partial();
const role = z.enum(["readonly", "operator", "admin"]);
const memberships = z.array(z.object({ workspaceId: z.number().int(), role })).max(200);
export const newUser = z.object({ username, password, isOwner: z.boolean(), memberships });
export const editUser = z.object({ password, isOwner: z.boolean(), disabled: z.boolean(), memberships, resetTotp: z.literal(true) }).partial();

const tunnelBase = z.object({
  descr: name, enabled: z.boolean(), listenPort: port, mtu, addresses: z.array(cidr).max(10),
  endpointHost: hostOrEmpty, endpointPort: port.nullable(), dns: dns.nullable(), clientRoutes: routes.nullable(), wanRule: z.boolean(),
});
export const newTunnel = tunnelBase.partial({ endpointHost: true, endpointPort: true, dns: true, clientRoutes: true, enabled: true, mtu: true })
  .refine((t) => t.addresses.length > 0, { message: "Give the tunnel an address, such as 10.0.10.1/24.", path: ["addresses"] });
export const editTunnel = tunnelBase.partial().extend({ regenerateKey: z.literal(true).optional() });

const peerBase = z.object({
  name, allowedIps: z.array(cidr).min(1).max(50), endpoint: host.nullable(), port: port.nullable(),
  keepalive: z.number().int().min(0).max(65535).nullable(), dns: dns.nullable(), clientRoutes: routes.nullable(), mtu: mtu.nullable(),
});
export const newPeer = peerBase.partial().required({ name: true }).extend({ tunnel: z.string().max(30), publicKey: wgKey.optional(), rules: ruleSpecs });
export const editPeer = peerBase.partial().extend({ enabled: z.boolean().optional() });
export const supplyKey = z.object({ privateKey: wgKey, psk: wgKey.nullable().optional() });

const files = z.array(z.object({ name: z.string().max(300), data: z.string().max(3_000_000) })).max(500);
export const importPreview = z.object({ files });
export const importCommit = z.object({
  files, takeRules: z.array(z.number().int()).max(2000), names: z.record(z.string(), name), endpointHost: hostOrEmpty.optional(),
});
export type NewPeer = z.infer<typeof newPeer>;
export type EditPeer = z.infer<typeof editPeer>;
export type NewRuleInput = z.infer<typeof newRule>;
export type EditRule = z.infer<typeof editRule>;
export type NewAlias = z.infer<typeof newAlias>;
export type EditAlias = z.infer<typeof editAlias>;
export type NewTunnel = z.infer<typeof newTunnel>;
export type EditTunnel = z.infer<typeof editTunnel>;
export type ImportCommit = z.infer<typeof importCommit>;
