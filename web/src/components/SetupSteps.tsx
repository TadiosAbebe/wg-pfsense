import { useRef, useState } from "react";
import type { ConnectionCheck } from "../../../shared/types.ts";
import { Button, Field, Notice, useAction, useToast } from "../ui.tsx";

export function Checks({ checks, good, bad }: { checks: ConnectionCheck[]; good: string; bad: string }) {
  const ok = checks.every((c) => c.ok);
  return <div role="status"><Notice tone={ok ? "info" : "warn"}>{ok ? good : bad}</Notice>
    <table><tbody>{checks.map((c) => <tr key={c.label}><td className={c.ok ? "act-pass" : "act-block"}>{c.ok ? "OK" : "Failed"}</td><td><strong>{c.label}</strong><span className="hint">{c.detail}</span></td></tr>)}</tbody></table></div>;
}

export function ScriptBox({ script }: { script: string }) {
  const area = useRef<HTMLTextAreaElement>(null), box = useRef<HTMLDetailsElement>(null), toast = useToast();
  const copy = async () => {
    try { await navigator.clipboard.writeText(script); toast("Script copied"); }
    catch { box.current!.open = true; area.current!.select(); toast("Press Ctrl+C to copy the selected script", "warn"); }
  };
  return <><div><Button kind="primary" onClick={() => void copy()}>Copy script</Button></div>
    <details ref={box}><summary>Read the script</summary><textarea ref={area} className="mono" readOnly rows={14} value={script} aria-label="Setup script" spellCheck={false} /></details></>;
}
export const RunIt = ({ url }: { url: string }) => <>Open <a href={`${url}/diag_command.php`} target="_blank" rel="noreferrer">Diagnostics, Command Prompt</a>, paste it into <strong>Execute PHP Commands</strong> and press Execute.</>;

/** Copy the script, run it on pfSense, paste what it prints. */
export function SetupSteps({ url, script, action, onCode }: { url: string; script: string; action: string; onCode: (code: string) => Promise<ConnectionCheck[]> }) {
  const [code, setCode] = useState(""), [checks, setChecks] = useState<ConnectionCheck[] | null>(null), { busy, error, run } = useAction();
  return (
    <ol className="steps">
      <li><h2>Copy the script</h2><p className="muted">It skips WireGuard and the REST API if they are already installed, then adds a limited user, an API key and, if needed, a certificate. pfSense keeps the previous configuration in its history.</p>
        <ScriptBox script={script} /></li>
      <li><h2>Run it on pfSense</h2><p><RunIt url={url} /> It can take a few minutes.</p>
        <p className="hint">Installing the REST API restarts the pfSense web interface. If the page stops loading, wait a minute and run the script again to see the result.</p></li>
      <li><h2>Paste the result</h2>
        <form className="stack" onSubmit={(e) => { e.preventDefault(); void run(async () => { setChecks(null); setChecks(await onCode(code)); }); }}>
          <Field label="Connection code" hint="Starts with WGP1. Pasting everything pfSense printed also works.">{(f) => <textarea {...f} rows={4} className="mono" required value={code} onChange={(e) => setCode(e.target.value)} spellCheck={false} />}</Field>
          {busy && <p className="hint" role="status">Connecting. This can take 20 seconds while pfSense restarts its web interface.</p>}
          {error && <Notice tone="error">{error}</Notice>}
          {checks && <Checks checks={checks} good="The portal can read everything it needs." bad="Some checks failed. Fix these, then try again." />}
          <footer><Button kind="primary" type="submit" busy={busy}>{action}</Button></footer>
        </form></li>
    </ol>
  );
}
