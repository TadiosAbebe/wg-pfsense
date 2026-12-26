import { useState } from "react";
import { api, qc } from "../api.ts";
import { Button, Notice, Text, useAction } from "../ui.tsx";

// A quiet picture of a subnet: the same squares the tunnel pages use.
const PATTERN = Array.from({ length: 900 }, (_, i) => { const n = (i * 7919 + (i >> 3) * 104729) % 97; return n < 17 ? "online" : n < 29 ? "idle" : n < 32 ? "disabled" : "free"; });

export function Gate({ setup }: { setup: boolean }) {
  const { busy, error, run } = useAction(), [needCode, setNeedCode] = useState(false);
  const [f, set] = useState({ token: "", username: "", password: "", code: "" });
  const on = (k: keyof typeof f) => (v: string) => set({ ...f, [k]: v });
  const submit = () => run(async () => {
    if (setup) await api.post("/setup", { token: f.token.trim(), username: f.username, password: f.password });
    else {
      const r = await api.post<{ needCode?: true }>("/login", { username: f.username, password: f.password, code: f.code || undefined });
      if (r.needCode) return void setNeedCode(true);
    }
    await qc.resetQueries();
  });
  return (
    <div className="gate">
      <div className="gate-form">
        <div className="stack" style={{ gap: ".4rem" }}><h1>{setup ? "Create the first owner" : "WireGuard portal"}</h1><p className="muted">{setup ? "The setup token is in the portal's log. It works once." : "Manage tunnels and peers on your pfSense firewalls."}</p></div>
        <form onSubmit={(e) => { e.preventDefault(); void submit(); }}>
          {setup && <Text label="Setup token" required className="mono" autoComplete="off" value={f.token} onValue={on("token")} />}
          {!needCode ? <>
            <Text label="Username" required autoFocus autoComplete="username" autoCapitalize="none" value={f.username} onValue={on("username")} />
            <Text label="Password" required type="password" autoComplete={setup ? "new-password" : "current-password"} hint={setup ? "At least 12 characters." : undefined} value={f.password} onValue={on("password")} />
          </> : <Text key="code" label="Two-factor code" required autoFocus autoComplete="one-time-code" hint="From your authenticator app, or a recovery code." value={f.code} onValue={on("code")} />}
          {error && <Notice tone="error">{error}</Notice>}
          <Button kind="primary" type="submit" busy={busy}>{setup ? "Create owner" : "Sign in"}</Button>
          {needCode && <Button kind="quiet" onClick={() => setNeedCode(false)}>Use a different account</Button>}
        </form>
      </div>
      <div className="gate-map" aria-hidden>{PATTERN.map((s, i) => <span key={i} className={`cell ${s}`} />)}</div>
    </div>
  );
}
