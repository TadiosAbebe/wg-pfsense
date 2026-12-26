import { useState } from "react";
import { api, qc, useSession } from "../api.ts";
import { Button, Dialog, Notice, Text, useAction } from "../ui.tsx";

export function Account() {
  const { data } = useSession(), u = data!.user!, pw = useAction(), tf = useAction();
  const [current, setCur] = useState(""), [next, setNext] = useState(""), [enrol, setEnrol] = useState<{ secret: string; qr: string } | null>(null), [code, setCode] = useState(""), [codes, setCodes] = useState<string[] | null>(null), [off, setOff] = useState(false), [offPw, setOffPw] = useState("");
  const refresh = () => qc.invalidateQueries({ queryKey: ["session"] });
  return (
    <div className="narrow stack" style={{ gap: "1.5rem" }}><h1>Your account</h1>
      <section className="sheet stack"><h2>Two-factor sign-in</h2>
        {codes ? <><Notice tone="warn">Save these recovery codes now. Each works once if you lose your phone, and they are not shown again.</Notice><ul className="codes mono">{codes.map((c) => <li key={c}>{c}</li>)}</ul><div><Button kind="primary" onClick={() => setCodes(null)}>I have saved them</Button></div></>
          : u.totpEnabled ? <><p>On. You enter a code from your phone when signing in.</p><div><Button onClick={() => setOff(true)}>Turn off two-factor</Button></div></>
          : !enrol ? <><p>Off. Turn it on to require a code from your phone as well as your password.</p>{tf.error && <Notice tone="error">{tf.error}</Notice>}<div><Button kind="primary" busy={tf.busy} onClick={() => void tf.run(async () => setEnrol(await api.post("/me/totp/start")))}>Set up two-factor</Button></div></>
          : <form className="stack" onSubmit={(e) => { e.preventDefault(); void tf.run(async () => { const r = await api.post<{ recoveryCodes: string[] }>("/me/totp/confirm", { code }); setCodes(r.recoveryCodes); setEnrol(null); await refresh(); }, "Two-factor is on"); }}>
            <p>Scan this with an authenticator app, then enter the code it shows.</p><img className="qr" alt="QR code for your authenticator app" src={`data:image/svg+xml,${encodeURIComponent(enrol.qr)}`} /><details><summary>Enter the key by hand</summary><p className="mono">{enrol.secret}</p></details>
            <Text label="Code" required inputMode="numeric" autoComplete="one-time-code" value={code} onValue={setCode} />{tf.error && <Notice tone="error">{tf.error}</Notice>}<footer><Button onClick={() => setEnrol(null)}>Cancel</Button><Button kind="primary" type="submit" busy={tf.busy}>Turn on two-factor</Button></footer></form>}
      </section>
      <form className="sheet stack" onSubmit={(e) => { e.preventDefault(); void pw.run(async () => { await api.post("/me/password", { current, password: next }); setCur(""); setNext(""); }, "Password changed"); }}>
        <h2>Password</h2><Text label="Current password" required type="password" autoComplete="current-password" value={current} onValue={setCur} /><Text label="New password" required type="password" autoComplete="new-password" hint="At least 12 characters. Your other sessions are signed out." value={next} onValue={setNext} />
        {pw.error && <Notice tone="error">{pw.error}</Notice>}<footer><Button kind="primary" type="submit" busy={pw.busy}>Change password</Button></footer>
      </form>
      {off && <Dialog title="Turn off two-factor?" onClose={() => setOff(false)}><form onSubmit={(e) => { e.preventDefault(); void tf.run(async () => { await api.post("/me/totp/disable", { password: offPw }); setOff(false); setOffPw(""); await refresh(); }, "Two-factor is off"); }}><Text label="Your password" required type="password" autoComplete="current-password" value={offPw} onValue={setOffPw} />{tf.error && <Notice tone="error">{tf.error}</Notice>}<footer><Button onClick={() => setOff(false)}>Cancel</Button><Button kind="danger" type="submit" busy={tf.busy}>Turn off</Button></footer></form></Dialog>}
    </div>
  );
}
