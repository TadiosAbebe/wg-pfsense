import { QueryClient, useQuery } from "@tanstack/react-query";
import { createContext, useContext } from "react";
import { ROLE_RANK, type Role, type SessionInfo, type WorkspaceDetail, type WorkspaceState, type WorkspaceSummary } from "../../shared/types.ts";

export class ApiError extends Error { constructor(readonly kind: string, message: string) { super(message); } }
export const qc = new QueryClient({ defaultOptions: { queries: { retry: false, refetchOnWindowFocus: true, staleTime: 3000 } } });

async function send(method: string, path: string, body?: unknown): Promise<Response> {
  const csrf = qc.getQueryData<SessionInfo>(["session"])?.csrf;
  let r: Response;
  try {
    r = await fetch(`/api${path}`, { method, headers: { ...(body !== undefined && { "content-type": "application/json" }), ...(csrf && { "x-csrf-token": csrf }) }, body: body === undefined ? undefined : JSON.stringify(body) });
  } catch { throw new ApiError("offline", "The portal did not respond. Check your connection and try again."); }
  if (r.ok) return r;
  const e = await r.json().catch(() => ({}));
  if (r.status === 401 && path !== "/login") void qc.invalidateQueries({ queryKey: ["session"] });
  throw new ApiError(e.error ?? "error", e.message ?? `The portal returned an error (${r.status}).`);
}
export const api = {
  get: async <T,>(p: string): Promise<T> => (await send("GET", p)).json(),
  text: async (p: string) => (await send("GET", p)).text(),
  post: async <T = { ok: true }>(p: string, b: unknown = {}): Promise<T> => (await send("POST", p, b)).json(),
  patch: async <T = { warnings?: string[] }>(p: string, b: unknown): Promise<T> => (await send("PATCH", p, b)).json(),
  put: async <T = { warnings?: string[] }>(p: string, b: unknown): Promise<T> => (await send("PUT", p, b)).json(),
  del: async <T = { warnings?: string[] }>(p: string): Promise<T> => (await send("DELETE", p)).json(),
  async download(p: string) {
    const r = await send("GET", p), a = document.createElement("a");
    a.href = URL.createObjectURL(await r.blob());
    a.download = /filename="([^"]+)"/.exec(r.headers.get("content-disposition") ?? "")?.[1] ?? "download";
    a.click();
    setTimeout(() => URL.revokeObjectURL(a.href), 5000);
  },
};

export const useSession = () => useQuery({ queryKey: ["session"], queryFn: () => api.get<SessionInfo>("/session"), staleTime: 60_000 });
export const useWorkspaces = () => useQuery({ queryKey: ["workspaces"], queryFn: () => api.get<WorkspaceSummary[]>("/workspaces") });

export interface WsCtx { ws: WorkspaceDetail; state: WorkspaceState; can: (r: Role) => boolean; editable: boolean; refresh: () => Promise<unknown>; path: string }
export const WsContext = createContext<WsCtx | null>(null);
export const useWs = () => useContext(WsContext)!;
export const atLeast = (have: Role, need: Role) => ROLE_RANK[have] >= ROLE_RANK[need];

export const keyPath = (pk: string) => pk.replaceAll("+", "-").replaceAll("/", "_").replace(/=+$/, "");
export function bytes(n: number) {
  const u = ["B", "KB", "MB", "GB", "TB"]; let i = 0;
  while (n >= 1000 && i < u.length - 1) { n /= 1000; i++; }
  return `${i && n < 10 ? n.toFixed(1) : Math.round(n)} ${u[i]}`;
}
export function ago(sec: number | null) {
  if (!sec) return "Never";
  const s = Math.max(0, Date.now() / 1000 - sec);
  if (s < 60) return "Just now";
  for (const [d, u] of [[86400, "day"], [3600, "hour"], [60, "minute"]] as const) if (s >= d) { const n = Math.floor(s / d); return `${n} ${u}${n > 1 ? "s" : ""} ago`; }
}
export const host = (cidr: string) => cidr.replace(/\/(32|128)$/, "");
export const splitList = (s: string) => s.split(/[\s,]+/).filter(Boolean);
