export type Role = "readonly" | "operator" | "admin" | "owner";
export type WorkspaceRole = Exclude<Role, "owner">;
export const ROLE_RANK: Record<Role, number> = { readonly: 0, operator: 1, admin: 2, owner: 3 };

export const WORKSPACE_COLOURS = ["petrol", "ochre", "plum", "moss", "brick", "slate"] as const;
export type WorkspaceColour = (typeof WORKSPACE_COLOURS)[number];

/** One line in a peer's access list. pfSense checks them top to bottom and stops at the first match. */
export interface RuleSpec {
  action: "pass" | "block" | "reject";
  protocol: "any" | "tcp" | "udp" | "tcp/udp" | "icmp";
  /** "any", an address, a CIDR, an alias name, or an interface id. */
  destination: string;
  /** Port, range "80:90" or port alias. Empty means any port. */
  port: string;
  log: boolean;
  descr: string;
}

export interface WorkspaceSummary {
  id: number;
  name: string;
  colour: WorkspaceColour;
  role: Role;
}

export interface WorkspaceDetail extends WorkspaceSummary {
  url: string;
  hasCa: boolean;
  endpointHost: string;
  dns: string[];
  clientRoutes: string[];
  keepalive: number;
}

export interface SessionInfo {
  user: { id: number; username: string; isOwner: boolean; totpEnabled: boolean } | null;
  csrf: string | null;
  needsSetup: boolean;
}

export type PeerStatus = "online" | "idle" | "disabled";

export interface PeerView {
  publicKey: string;
  name: string;
  tunnel: string | null;
  enabled: boolean;
  status: PeerStatus;
  allowedIps: string[];
  endpoint: string | null;
  port: number | null;
  keepalive: number | null;
  latestHandshake: number | null;
  remoteEndpoint: string | null;
  rx: number;
  tx: number;
  /** The portal holds this peer's private key, so config and QR are available. */
  hasClientKey: boolean;
  dns: string[] | null;
  clientRoutes: string[] | null;
  mtu: number | null;
  rules: RuleSpec[];
  /** Managed rules use options the portal cannot represent; edit those in pfSense. */
  rulesLocked: string | null;
  /** An existing pfSense rule that lets this peer through regardless of its own list. */
  openBy: string | null;
  warnings: string[];
}

export interface TunnelView {
  name: string;
  descr: string;
  enabled: boolean;
  up: boolean;
  listenPort: number;
  publicKey: string;
  mtu: number;
  addresses: string[];
  assignedInterface: string | null;
  /** Interface or group its peer rules are written to; null when pfSense has nowhere to put them. */
  rulesOn: string | null;
  wanRule: boolean;
  endpointHost: string;
  endpointPort: number | null;
  dns: string[] | null;
  clientRoutes: string[] | null;
  /** Addresses in use by something other than a peer (the tunnel itself, leftover rules). */
  reserved: { address: string; reason: string }[];
}

export interface FirewallRuleView {
  tracker: number;
  interface: string;
  action: string;
  protocol: string;
  source: string;
  destination: string;
  port: string;
  descr: string;
  disabled: boolean;
  managedPeer: string | null;
  ipVersion: "inet" | "inet6" | "inet46";
  log: boolean;
  /** Options set in pfSense that the portal keeps but cannot edit. */
  extras: string[];
  /** Why this rule cannot be edited as a firewall rule, or null. */
  locked: string | null;
  managed: boolean;
}

/** A pfSense alias: a named list of addresses or ports that rules can refer to. */
export interface AliasView {
  name: string;
  type: string;
  descr: string;
  entries: { value: string; note: string }[];
  /** Firewall rules and other lists that refer to it. NAT and other parts of pfSense are not checked. */
  usedBy: string[];
  /** Used by the VPN's rules, or contains VPN addresses. */
  vpn: boolean;
  locked: string | null;
}

export interface WorkspaceState {
  fetchedAt: number;
  stale: boolean;
  problem: { kind: string; message: string } | null;
  pfsenseVersion: string;
  wireguardEnabled: boolean;
  tunnels: TunnelView[];
  peers: PeerView[];
  rules: FirewallRuleView[];
  aliases: AliasView[];
  /** Rules can be put on pfSense's WireGuard interface group. */
  wireguardGroup: boolean;
  interfaces: { id: string; name: string }[];
}

export interface AuditEntry {
  id: number;
  at: number;
  workspaceId: number | null;
  workspaceName: string | null;
  username: string;
  ip: string;
  action: string;
  target: string;
  detail: Record<string, unknown> | null;
  result: "ok" | "failed";
  error: string | null;
}

export interface UserView {
  id: number;
  username: string;
  isOwner: boolean;
  disabled: boolean;
  totpEnabled: boolean;
  memberships: { workspaceId: number; role: WorkspaceRole }[];
}

export interface ConnectionCheck { label: string; ok: boolean; detail: string; kind?: string }

/** A firewall being connected with the setup script. */
export interface SetupView { id: string; name: string; url: string; script: string }

export interface ImportPreview {
  tunnels: { name: string; descr: string; peers: number }[];
  peers: {
    publicKey: string; name: string; tunnel: string | null; allowedIps: string[];
    key: "stored" | "in_upload" | "missing"; file: string | null; problems: string[];
  }[];
  files: { file: string; result: "matched" | "already" | "no_peer" | "other_server" | "invalid"; message: string; peer: string | null }[];
  rules: { tracker: number; peerKey: string; peerName: string; summary: string; descr: string; eligible: boolean; reason: string | null }[];
  suggestedEndpoint: string | null;
}
