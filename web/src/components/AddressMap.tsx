import { useMemo, useRef, useState, type KeyboardEvent } from "react";
import { contains, formatIp, network, overlaps, parseCidr, size, type Cidr } from "../../../shared/ip.ts";
import type { PeerView, TunnelView } from "../../../shared/types.ts";

const WORDS = { online: "Online", idle: "Idle", disabled: "Off", reserved: "Reserved", free: "Free" } as const;
type CellState = keyof typeof WORDS;
interface Cell { ip: string; state: CellState; peer?: PeerView; note?: string }

export function StateMark({ state }: { state: PeerView["status"] }) {
  return <span className="state"><span className={`cell ${state}`} aria-hidden />{WORDS[state]}</span>;
}

export function AddressMap({ tunnel, peers, selected, fresh, onPeer, onFree }: {
  tunnel: TunnelView; peers: PeerView[]; selected: string | null; fresh: string | null; onPeer: (pk: string) => void; onFree: ((ip: string) => void) | null;
}) {
  const nets = useMemo(() => tunnel.addresses.map(parseCidr).filter((c): c is Cidr => c?.family === 4), [tunnel.addresses]);
  const [netIndex, setNet] = useState(0), [blockAt, setBlock] = useState<string | null>(null), [focus, setFocus] = useState<number | null>(null), [hover, setHover] = useState<number | null>(null);
  const grid = useRef<HTMLDivElement>(null);
  const net = nets[netIndex] ?? nets[0];

  const owned = useMemo(() => peers.flatMap((p) => p.allowedIps.map((a) => ({ p, c: parseCidr(a) }))).filter((x): x is { p: PeerView; c: Cidr } => x.c?.family === 4 && x.c.prefix > 0), [peers]);

  // Large ranges are shown one /24 at a time: every block in use, plus the first.
  const blocks = useMemo(() => {
    if (!net) return [];
    if (net.prefix >= 24) return [{ start: network(net), prefix: net.prefix, count: owned.length }];
    const m = new Map<bigint, number>([[network(net), 0], [(net.value >> 8n) << 8n, 0]]);
    for (const { c } of owned) if (contains(net, c)) { const b = (network(c) >> 8n) << 8n; m.set(b, (m.get(b) ?? 0) + 1); }
    return [...m].sort((a, b) => (a[0] < b[0] ? -1 : 1)).map(([start, count]) => ({ start, prefix: 24, count }));
  }, [net, owned]);
  const block = blocks.find((b) => b.start.toString() === blockAt) ?? blocks[0];

  const cells = useMemo<Cell[]>(() => {
    if (!block || !net) return [];
    const b: Cidr = { family: 4, value: block.start, prefix: block.prefix }, n = Number(size(b)), lo = network(net), hi = lo + size(net) - 1n;
    const here = owned.filter((o) => overlaps(o.c, b)), res = new Map(tunnel.reserved.map((r) => [r.address, r.reason]));
    return Array.from({ length: n }, (_, i) => {
      const v = block.start + BigInt(i), ip = formatIp(4, v);
      const hit = here.filter((o) => contains(o.c, { family: 4, value: v, prefix: 32 })).sort((x, y) => y.c.prefix - x.c.prefix)[0];
      if (hit) return { ip, state: hit.p.status, peer: hit.p };
      if (res.has(ip)) return { ip, state: "reserved", note: res.get(ip) };
      if (net.prefix < 31 && (v === lo || v === hi)) return { ip, state: "reserved", note: v === lo ? "Network address" : "Broadcast address" };
      return { ip, state: "free" };
    });
  }, [block, net, owned, tunnel.reserved]);

  if (!net) return null;
  const perRow = () => { const g = grid.current?.querySelector<HTMLElement>(".map-cells"); return g ? getComputedStyle(g).gridTemplateColumns.split(" ").length : 32; };
  const say = (c: Cell) => c.peer ? `${c.ip} ${c.peer.name || "Unnamed peer"}, ${WORDS[c.state].toLowerCase()}` : c.note ? `${c.ip} ${c.note}` : `${c.ip} free${onFree ? ", select to add a peer here" : ""}`;
  const open = (c: Cell) => { if (c.peer) onPeer(c.peer.publicKey); else if (c.state === "free") onFree?.(c.ip); };
  const move = (e: KeyboardEvent) => {
    const step = { ArrowRight: 1, ArrowLeft: -1, ArrowDown: perRow(), ArrowUp: -perRow() }[e.key];
    const at = focus ?? 0, to = e.key === "Home" ? 0 : e.key === "End" ? cells.length - 1 : step ? at + step : null;
    if (to === null) return;
    e.preventDefault();
    if (to >= 0 && to < cells.length) { setFocus(to); grid.current?.querySelector<HTMLElement>(`[data-i="${to}"]`)?.focus(); }
  };
  const used = cells.filter((c) => c.peer).length, shown = hover ?? focus;
  const rows = Array.from({ length: Math.ceil(cells.length / 32) }, (_, r) => cells.slice(r * 32, r * 32 + 32));
  return (
    <section className="sheet stack" aria-label="Address map">
      <div className="row spread">
        <h2>Addresses</h2>
        <div className="row">
          {nets.length > 1 && <select aria-label="Network" style={{ width: "auto" }} value={netIndex} onChange={(e) => { setNet(Number(e.target.value)); setBlock(null); }}>{nets.map((n, i) => <option key={i} value={i}>{formatIp(4, network(n))}/{n.prefix}</option>)}</select>}
          {blocks.length > 1 && <select aria-label="Block" style={{ width: "auto" }} value={block!.start.toString()} onChange={(e) => { setBlock(e.target.value); setFocus(null); }}>{blocks.map((b) => <option key={b.start.toString()} value={b.start.toString()}>{formatIp(4, b.start)}/24, {b.count} in use</option>)}</select>}
          <span className="muted">{used} of {cells.length} in use here</span>
        </div>
      </div>
      <div className="map-frame" ref={grid} role="group" aria-label="One square per address. Use the arrow keys to move." onKeyDown={move} onMouseLeave={() => setHover(null)}>
        {rows.map((row, r) => (
          <div className="map-row" key={r}>
            <span aria-hidden>.{Number((block!.start + BigInt(r * 32)) & 255n)}</span>
            <div className="map-cells">
              {row.map((c, j) => {
                const i = r * 32 + j, inert = c.state === "reserved" || (c.state === "free" && !onFree);
                return <button key={c.ip} type="button" data-i={i} tabIndex={(focus ?? 0) === i ? 0 : -1} aria-label={say(c)} aria-disabled={inert || undefined}
                  className={`cell ${c.state}${inert ? " fixed" : ""}${c.peer && c.peer.publicKey === selected ? " selected" : ""}${c.peer && c.peer.publicKey === fresh ? " fresh" : ""}`}
                  onClick={() => { setFocus(i); open(c); }} onFocus={() => setFocus(i)} onMouseEnter={() => setHover(i)} />;
              })}
            </div>
          </div>
        ))}
      </div>
      <div className="row spread">
        <p className="readout" aria-hidden>{shown !== null && cells[shown] ? say(cells[shown]) : <span className="muted">Point at a square to see who has it.</span>}</p>
        <div className="legend">{(Object.keys(WORDS) as CellState[]).map((s) => <span key={s}><span className={`cell ${s}`} />{WORDS[s]}</span>)}</div>
      </div>
    </section>
  );
}
