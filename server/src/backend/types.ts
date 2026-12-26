import type { ConnectionCheck } from "../../../shared/types.ts";

/** Everything the portal needs from a firewall. A second implementation can target Netgate's own API. */
export interface FwTunnel {
  name: string; enabled: boolean; descr: string; listenPort: number;
  publicKey: string; mtu: number; addresses: string[];
}
export interface FwPeer {
  publicKey: string; enabled: boolean; tunnel: string | null; descr: string;
  endpoint: string | null; port: number | null; keepalive: number | null; allowedIps: string[];
}
export interface FwRule {
  tracker: number; type: "pass" | "block" | "reject"; interfaces: string[]; floating: boolean; quick: boolean;
  ipprotocol: "inet" | "inet6" | "inet46"; protocol: string | null;
  /** Interface names inside addresses are normalised to internal ids ("wan", "opt1:ip", "!lan"). */
  source: string; sourcePort: string | null; destination: string; destinationPort: string | null;
  descr: string; disabled: boolean; log: boolean;
  /** Options set in pfSense that the portal has no field for. */
  extras: string[];
}
export type NewRule = Omit<FwRule, "tracker" | "extras" | "sourcePort" | "floating" | "quick">;

export interface FwInterface { id: string; device: string; descr: string; enabled: boolean; addresses: string[] }
export interface FwAlias { name: string; type: string; descr: string; entries: { value: string; note: string }[] }
export interface FwPeerStatus {
  publicKey: string; endpoint: string | null; latestHandshake: number | null; rx: number; tx: number;
}
export interface FwTunnelStatus { name: string; up: boolean; peers: FwPeerStatus[] }
export interface FwWgSettings { enabled: boolean; interfaceGroup: "all" | "unassigned" | "none" }

export interface FwConfig {
  version: string; settings: FwWgSettings; tunnels: FwTunnel[]; peers: FwPeer[];
  rules: FwRule[]; interfaces: FwInterface[]; aliases: FwAlias[];
}

export type TunnelInput = Pick<FwTunnel, "enabled" | "descr" | "listenPort" | "mtu" | "addresses">;
export type PeerInput = Omit<FwPeer, "publicKey">;

export interface FirewallBackend {
  readConfig(): Promise<FwConfig>;
  readStatus(): Promise<FwTunnelStatus[]>;
  check(): Promise<ConnectionCheck[]>;

  enableWireguard(): Promise<void>;
  createTunnel(t: TunnelInput & { privateKey: string }): Promise<string>;
  updateTunnel(name: string, patch: Partial<TunnelInput> & { privateKey?: string }): Promise<void>;
  deleteTunnel(name: string): Promise<void>;

  createPeer(publicKey: string, p: PeerInput & { psk?: string }): Promise<void>;
  updatePeer(publicKey: string, patch: Partial<PeerInput> & { psk?: string; newPublicKey?: string }): Promise<void>;
  deletePeer(publicKey: string): Promise<void>;

  /** Inserts directly above `before`, or at the end when it is null. Returns the new tracker. */
  createRule(r: NewRule, before: number | null): Promise<number>;
  updateRuleDescr(tracker: number, descr: string): Promise<void>;
  /** `place` also moves it: directly above `before`, or to the end when that is null. */
  updateRule(tracker: number, patch: Partial<NewRule>, place?: { before: number | null }): Promise<void>;
  deleteRule(tracker: number): Promise<void>;

  createAlias(a: FwAlias): Promise<void>;
  /** pfSense aliases cannot be renamed through the API. */
  updateAlias(name: string, patch: Partial<Omit<FwAlias, "name">>): Promise<void>;
  deleteAlias(name: string): Promise<void>;

  /** Resolve once pfSense reports nothing pending; false if it did not within the time limit. */
  applyWireguard(): Promise<boolean>;
  applyFirewall(): Promise<boolean>;
  close(): Promise<void>;
}
