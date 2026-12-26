import { useId } from "react";
import type { RuleSpec } from "../../../shared/types.ts";
import { useWs } from "../api.ts";
import { Check } from "../ui.tsx";

export type Mode = "none" | "full" | "selected" | "custom";
export const FULL: RuleSpec = { action: "pass", protocol: "any", destination: "any", port: "", log: false, descr: "" };
const BLOCK_REST: RuleSpec = { ...FULL, action: "block", descr: "Block everything else" };
const EMPTY: RuleSpec = { ...FULL, destination: "" };
const catchAll = (r: RuleSpec) => r.protocol === "any" && r.destination === "any";

export function modeOf(rules: RuleSpec[]): Mode {
  if (!rules.length) return "none";
  if (rules.length === 1 && rules[0]!.action === "pass" && catchAll(rules[0]!)) return "full";
  const last = rules.at(-1)!, body = last.action === "block" && catchAll(last) ? rules.slice(0, -1) : rules;
  return body.length && body.every((r) => r.action === "pass" && !catchAll(r)) ? "selected" : "custom";
}
export function describe(rules: RuleSpec[], openBy: string | null): string {
  const m = modeOf(rules);
  if (m === "none") return openBy ? "Set by other rules" : "No access";
  if (m === "full") return "Full access";
  const n = rules.filter((r) => !(r.action === "block" && catchAll(r))).length;
  return m === "selected" ? `${n} destination${n === 1 ? "" : "s"}` : `${rules.length} rule${rules.length === 1 ? "" : "s"}`;
}
/** Lines left blank are ignored so an untouched extra row does not block saving. */
export const clean = (rules: RuleSpec[]) => rules.filter((r) => r.destination.trim());

export function AccessEditor({ mode, rules, onChange }: { mode: Mode; rules: RuleSpec[]; onChange: (mode: Mode, rules: RuleSpec[]) => void }) {
  const { state } = useWs(), id = useId();
  const last = rules.at(-1), closes = !!last && last.action === "block" && catchAll(last);
  const lines = mode === "selected" && closes ? rules.slice(0, -1) : rules;
  const put = (next: RuleSpec[], rest = closes) => onChange(mode, mode === "selected" && rest ? [...next, BLOCK_REST] : next);
  const edit = (i: number, p: Partial<RuleSpec>) => put(lines.map((r, j) => {
    if (j !== i) return r;
    const n = { ...r, ...p };
    if (!["tcp", "udp", "tcp/udp"].includes(n.protocol)) n.port = "";
    return n;
  }));
  const pick = (m: Mode) => onChange(m, m === "none" ? [] : m === "full" ? [FULL] : m === "selected" ? [...(modeOf(rules) === "selected" ? lines : [EMPTY]), BLOCK_REST] : rules.length ? rules : [EMPTY]);
  const swap = (i: number, d: number) => { const n = [...lines]; [n[i], n[i + d]] = [n[i + d]!, n[i]!]; put(n); };
  const options: [Mode, string, string][] = [
    ["full", "Everything", "Any destination, including the internet if pfSense routes it."],
    ["selected", "Selected networks", "Only the destinations you list."],
    ["none", "No access list", "Nothing is allowed, unless another pfSense rule allows it."],
    ["custom", "Custom rules", "Allow and block in the order you choose."],
  ];
  return (
    <div className="stack">
      <fieldset><legend>What can this peer reach?</legend>
        <div className="modes">{options.map(([m, t, h]) => <label className="check" key={m}><input type="radio" name={id} checked={mode === m} onChange={() => pick(m)} /><span>{t}<span className="hint">{h}</span></span></label>)}</div>
      </fieldset>
      {(mode === "selected" || mode === "custom") && (
        <div>
          <datalist id={`${id}-d`}><option value="any" />{state.aliases.filter((a) => a.type !== "port").map((a) => <option key={a.name} value={a.name}>{a.descr}</option>)}{state.interfaces.map((i) => <option key={i.id} value={i.id}>{i.name} network</option>)}</datalist>
          <datalist id={`${id}-p`}>{state.aliases.filter((a) => a.type === "port").map((a) => <option key={a.name} value={a.name}>{a.descr}</option>)}</datalist>
          {lines.map((r, i) => (
            <div className="rule-line" key={i} role="group" aria-label={`Rule ${i + 1}`}>
              {mode === "custom" && <div className="full row spread">
                <select aria-label="Action" style={{ width: "auto" }} value={r.action} onChange={(e) => edit(i, { action: e.target.value as RuleSpec["action"] })}><option value="pass">Allow</option><option value="block">Block silently</option><option value="reject">Block and tell the sender</option></select>
                <span className="row"><button type="button" className="icon-btn" aria-label={`Move rule ${i + 1} up`} disabled={i === 0} onClick={() => swap(i, -1)}>↑</button><button type="button" className="icon-btn" aria-label={`Move rule ${i + 1} down`} disabled={i === lines.length - 1} onClick={() => swap(i, 1)}>↓</button></span>
              </div>}
              <label>Destination<input list={`${id}-d`} placeholder="10.1.0.0/16 or alias" value={r.destination} onChange={(e) => edit(i, { destination: e.target.value })} /></label>
              <label>Protocol<select value={r.protocol} onChange={(e) => edit(i, { protocol: e.target.value as RuleSpec["protocol"] })}><option value="any">Any</option><option value="tcp">TCP</option><option value="udp">UDP</option><option value="tcp/udp">TCP and UDP</option><option value="icmp">ICMP (ping)</option></select></label>
              <label>Port<input list={`${id}-p`} placeholder="Any" disabled={!["tcp", "udp", "tcp/udp"].includes(r.protocol)} value={r.port} onChange={(e) => edit(i, { port: e.target.value })} /></label>
              <button type="button" className="icon-btn" aria-label={`Remove rule ${i + 1}`} disabled={mode === "selected" && lines.length === 1} onClick={() => put(lines.filter((_, j) => j !== i))}>✕</button>
              <label className="full">Note<input value={r.descr} maxLength={80} onChange={(e) => edit(i, { descr: e.target.value })} /></label>
              {mode === "custom" && <div className="full"><Check label="Log matching traffic" checked={r.log} onChange={(log) => edit(i, { log })} /></div>}
            </div>
          ))}
          <div className="stack">
            <div><button type="button" className="btn btn-plain" onClick={() => put([...lines, EMPTY])}>Add {mode === "selected" ? "destination" : "rule"}</button></div>
            {mode === "selected" && <Check label="Block everything else" hint="Keeps broader pfSense rules from allowing more than this list." checked={closes} onChange={(on) => put(lines, on)} />}
          </div>
        </div>
      )}
    </div>
  );
}
