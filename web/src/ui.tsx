import { createContext, useCallback, useContext, useId, useLayoutEffect, useRef, useState, type ButtonHTMLAttributes, type InputHTMLAttributes, type MouseEvent, type ReactNode } from "react";

export function Button({ kind = "plain", busy, children, ...p }: ButtonHTMLAttributes<HTMLButtonElement> & { kind?: "primary" | "plain" | "danger" | "quiet"; busy?: boolean }) {
  return <button type="button" {...p} className={`btn btn-${kind} ${p.className ?? ""}`} disabled={p.disabled || busy} aria-busy={busy || undefined}>{children}</button>;
}

const ICONS = {
  edit: <path d="M4 20l1-4.5L16.5 4a2.1 2.1 0 0 1 3 0l.5.5a2.1 2.1 0 0 1 0 3L8.5 19 4 20zM14.5 6l3.5 3.5" />,
  moon: <path d="M20 14.5A8.5 8.5 0 0 1 9.5 4a8.5 8.5 0 1 0 10.5 10.5z" />,
  sun: <><circle cx="12" cy="12" r="4" /><path d="M12 2.5v2M12 19.5v2M2.5 12h2M19.5 12h2M5.3 5.3l1.4 1.4M17.3 17.3l1.4 1.4M5.3 18.7l1.4-1.4M17.3 6.7l1.4-1.4" /></>,
};
export function IconButton({ icon, label, ...p }: ButtonHTMLAttributes<HTMLButtonElement> & { icon: keyof typeof ICONS; label: string }) {
  return <button type="button" {...p} className={`icon-btn ${p.className ?? ""}`} aria-label={label} title={label}><svg viewBox="0 0 24 24" aria-hidden>{ICONS[icon]}</svg></button>;
}

export function Field({ label, hint, error, children }: { label: string; hint?: ReactNode; error?: string | null; children: (p: { id: string; "aria-describedby"?: string; "aria-invalid"?: true }) => ReactNode }) {
  const id = useId();
  return (
    <div className="field">
      <label htmlFor={id}>{label}</label>
      {children({ id, "aria-describedby": hint || error ? `${id}-h` : undefined, "aria-invalid": error ? true : undefined })}
      {(error || hint) && <div id={`${id}-h`} className={error ? "field-error" : "hint"}>{error || hint}</div>}
    </div>
  );
}
export function Text({ label, hint, value, onValue, ...p }: { label: string; hint?: ReactNode; value: string; onValue: (v: string) => void } & Omit<InputHTMLAttributes<HTMLInputElement>, "value" | "onChange">) {
  return <Field label={label} hint={hint}>{(f) => <input {...f} {...p} value={value} onChange={(e) => onValue(e.target.value)} />}</Field>;
}
export function Check({ label, hint, checked, onChange, disabled }: { label: ReactNode; hint?: ReactNode; checked: boolean; onChange: (v: boolean) => void; disabled?: boolean }) {
  return <label className="check"><input type="checkbox" checked={checked} disabled={disabled} onChange={(e) => onChange(e.target.checked)} /><span>{label}{hint && <span className="hint">{hint}</span>}</span></label>;
}
export function Switch({ checked, onChange, label, disabled }: { checked: boolean; onChange: (v: boolean) => void; label: string; disabled?: boolean }) {
  return <button type="button" role="switch" className="switch" aria-checked={checked} aria-label={label} title={label} disabled={disabled} onClick={(e) => { e.stopPropagation(); onChange(!checked); }}><span /></button>;
}
export const Notice = ({ tone = "info", children, action }: { tone?: "info" | "warn" | "error"; children: ReactNode; action?: ReactNode }) =>
  <div className={`notice notice-${tone}`} role={tone === "error" ? "alert" : undefined}><div>{children}</div>{action}</div>;
export const Loading = ({ what }: { what: string }) => <p className="loading" role="status">Loading {what}…</p>;

/** `light` also closes on a click outside, for dialogs with nothing to lose. */
export function Dialog({ title, onClose, children, wide, light }: { title: string; onClose: () => void; children: ReactNode; wide?: boolean; light?: boolean }) {
  const ref = useRef<HTMLDialogElement>(null), id = useId();
  // A layout effect, so the dialog closes while still in the page and focus returns to what opened it.
  useLayoutEffect(() => { const d = ref.current!; if (!d.open) d.showModal(); return () => d.close(); }, []);
  const outside = (e: MouseEvent) => { const r = ref.current!.getBoundingClientRect(); return e.clientX < r.left || e.clientX > r.right || e.clientY < r.top || e.clientY > r.bottom; };
  return (
    <dialog ref={ref} className={wide ? "wide" : ""} aria-labelledby={id} onCancel={(e) => { e.preventDefault(); onClose(); }}
      onMouseDown={(e) => { if (light && e.target === e.currentTarget && outside(e)) onClose(); }}>
      <header><h2 id={id}>{title}</h2><button type="button" className="close" aria-label="Close" onClick={onClose}>✕</button></header>
      <div className="dialog-body">{children}</div>
    </dialog>
  );
}

/** Runs a request, keeps its error next to the form, and reports warnings as a toast. */
export function useAction() {
  const [busy, setBusy] = useState(false), [error, setError] = useState<string | null>(null), toast = useToast();
  const run = useCallback(async <T,>(fn: () => Promise<T>, done?: string): Promise<T | undefined> => {
    setBusy(true); setError(null);
    try {
      const r = await fn(), w = (r as { warnings?: string[] } | undefined)?.warnings ?? [];
      if (done) toast(done);
      w.forEach((x) => toast(x, "warn"));
      return r;
    } catch (e: any) { setError(e.message); return undefined; } finally { setBusy(false); }
  }, [toast]);
  return { busy, error, run, clear: () => setError(null) };
}

type Toast = { id: number; text: string; tone: "ok" | "warn" | "error" };
const ToastCtx = createContext<(t: string, tone?: Toast["tone"]) => void>(() => {});
export const useToast = () => useContext(ToastCtx);
export function Toasts({ children }: { children: ReactNode }) {
  const [list, set] = useState<Toast[]>([]), n = useRef(0);
  const drop = (id: number) => set((l) => l.filter((t) => t.id !== id));
  const add = useCallback((text: string, tone: Toast["tone"] = "ok") => {
    const id = ++n.current;
    set((l) => [...l.slice(-3), { id, text, tone }]);
    if (tone === "ok") setTimeout(() => drop(id), 4000);
  }, []);
  return <ToastCtx.Provider value={add}>{children}<div className="toasts" role="status" popover="manual" ref={(e) => { if (e && list.length) { if (e.matches(":popover-open")) e.hidePopover(); e.showPopover(); } }}>{list.map((t) => <div key={t.id} className={`toast toast-${t.tone}`}><span>{t.text}</span><button aria-label="Dismiss" onClick={() => drop(t.id)}>✕</button></div>)}</div></ToastCtx.Provider>;
}

export function Confirm({ title, children, action, onConfirm, onClose, typed, blocked }: { title: string; children: ReactNode; action: string; onConfirm: () => Promise<unknown>; onClose: () => void; typed?: string; blocked?: boolean }) {
  const { busy, error, run } = useAction(), [t, setT] = useState("");
  return (
    <Dialog title={title} onClose={onClose}>
      {children}
      {typed && <Text label={`Type ${typed} to confirm`} value={t} onValue={setT} autoComplete="off" />}
      {error && <Notice tone="error">{error}</Notice>}
      <footer><Button onClick={onClose}>Cancel</Button><Button kind="danger" busy={busy} disabled={blocked || (!!typed && t !== typed)} onClick={() => void run(async () => { const r = await onConfirm(); onClose(); return r; })}>{action}</Button></footer>
    </Dialog>
  );
}
