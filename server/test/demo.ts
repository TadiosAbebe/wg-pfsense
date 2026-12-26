import { baseState, peer, rule, tunnel, type FakeState } from "./fake-pfrest.ts";

const PEOPLE = ["Abebe", "Sara", "Dawit", "Hanna", "Yonas", "Meron", "Kebede", "Liya", "Samuel", "Ruth", "Bekele", "Selam"], THINGS = ["laptop", "phone", "tablet", "home router", "workstation"];
/** Made-up data for development and the browser test. */
export function demoState(count: number): FakeState {
  const s = baseState(), rnd = (n: number, m: number) => (n * 7919 + 104729) % m;
  s.tunnels.push(tunnel("tun_wg0", { descr: "Staff VPN", addresses: [{ address: "10.0.10.1", mask: 24 }] }), tunnel("tun_wg1", { descr: "Vendors", listenport: "51821", addresses: [{ address: "10.40.0.1", mask: 22 }] }));
  for (let i = 0; i < count; i++) {
    const p = peer("tun_wg0", `10.0.10.${i + 2 + (i > 60 ? 4 : 0)}`, { descr: `${PEOPLE[i % PEOPLE.length]}'s ${THINGS[Math.floor(i / PEOPLE.length) % THINGS.length]}${i >= 60 ? ` ${Math.floor(i / 60) + 1}` : ""}`, enabled: rnd(i, 23) !== 3 });
    s.peers.push(p);
    if (p.enabled && rnd(i, 5) < 3) s.handshakes[p.publickey] = { ago: rnd(i, 5) < 2 ? rnd(i, 110) : 4000 + rnd(i, 900000), endpoint: `198.51.100.${rnd(i, 250)}:${40000 + i}`, rx: rnd(i, 997) * 3_100_000, tx: rnd(i, 991) * 9_700_000 };
  }
  s.peers.push(peer("tun_wg1", "10.40.0.5", { descr: "Lift maintenance" }), peer("tun_wg1", "10.40.2.9", { descr: "" }));
  s.rules.push(rule({ type: "block", interface: ["WireGuard"], source: "any", destination: "LAN:ip", protocol: "tcp", destination_port: "443", descr: "Keep peers off the pfSense login" }),
    rule({ type: "pass", interface: ["WireGuard"], source: "10.40.0.5", destination: "Servers", protocol: "tcp", destination_port: "WebPorts", descr: "Lift maintenance portal" }),
    rule({ type: "pass", interface: ["WireGuard"], source: "10.0.10.0/24", destination: "any", descr: "Staff can reach everything" }));
  return s;
}
