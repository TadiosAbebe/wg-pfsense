import cookie from "@fastify/cookie";
import helmet from "@fastify/helmet";
import rateLimit from "@fastify/rate-limit";
import fastifyStatic from "@fastify/static";
import Fastify, { type FastifyInstance, type FastifyRequest } from "fastify";
import { existsSync } from "node:fs";
import { resolve } from "node:path";
import type { z } from "zod";
import { ROLE_RANK, type Role } from "../../shared/types.ts";
import { Audit, type Actor } from "./audit/index.ts";
import { Auth, type Session } from "./auth/index.ts";
import type { Vault } from "./crypto/vault.ts";
import type { Db } from "./db/index.ts";
import { AppError } from "./errors.ts";
import { accountRoutes } from "./routes/account.ts";
import { workspaceRoutes } from "./routes/workspaces.ts";
import { Firewall } from "./services/firewall.ts";
import { Importer } from "./services/import.ts";
import { Peers } from "./services/peers.ts";
import { Setups } from "./services/setups.ts";
import { Tunnels } from "./services/tunnels.ts";
import { Workspaces, type Workspace } from "./services/workspaces.ts";

/** "public", "user" (any signed-in user), or the least role needed. Roles are checked against `:ws`. */
export type Access = "public" | "user" | Role;
declare module "fastify" {
  interface FastifyContextConfig { access?: Access }
  interface FastifyRequest { session: Session | null; role: Role | null; ws: Workspace | null }
}

export interface AppOptions { db: Db; vault: Vault; cookieSecure: boolean; publicUrl?: string | null; trustProxy?: boolean | string; webRoot?: string; logger?: boolean }
export interface Ctx {
  db: Db; auth: Auth; audit: Audit; workspaces: Workspaces; peers: Peers; tunnels: Tunnels; importer: Importer; firewall: Firewall; setups: Setups; cookieSecure: boolean;
  parse<T extends z.ZodType>(schema: T, body: unknown): z.infer<T>;
  actor(req: FastifyRequest): Actor;
}
export const COOKIE = "wgp_session";

export async function buildApp(o: AppOptions): Promise<{ app: FastifyInstance; ctx: Ctx }> {
  const app = Fastify({
    trustProxy: o.trustProxy ?? false, bodyLimit: 256 * 1024, routerOptions: { maxParamLength: 200 },
    logger: o.logger ? { level: "info", redact: ["req.headers.cookie", "req.headers.authorization", 'req.headers["x-csrf-token"]'] } : false,
  });
  const workspaces = new Workspaces(o.db, o.vault);
  const ctx: Ctx = {
    db: o.db, auth: new Auth(o.db, o.vault), audit: new Audit(o.db), workspaces, cookieSecure: o.cookieSecure,
    peers: new Peers(workspaces), tunnels: new Tunnels(workspaces), importer: new Importer(workspaces), firewall: new Firewall(), setups: new Setups(workspaces),
    parse(schema, body) {
      const r = schema.safeParse(body);
      if (r.success) return r.data as any;
      const i = r.error.issues[0]!;
      throw new AppError("bad_request", i.path.length ? `${i.message} (${i.path.join(".")})` : i.message);
    },
    actor: (req) => ({ userId: req.session?.user.id ?? null, username: req.session?.user.username ?? "-", ip: req.ip }),
  };
  app.addHook("onClose", () => workspaces.closeAll());

  await app.register(helmet, {
    contentSecurityPolicy: { useDefaults: false, directives: {
      defaultSrc: ["'self'"], imgSrc: ["'self'", "data:", "blob:"], styleSrc: ["'self'", "'unsafe-inline'"], fontSrc: ["'self'"], objectSrc: ["'none'"],
      frameAncestors: ["'none'"], baseUri: ["'none'"], formAction: ["'self'"],
    } },
    strictTransportSecurity: o.cookieSecure, referrerPolicy: { policy: "no-referrer" },
  });
  await app.register(cookie);
  await app.register(rateLimit, { global: true, max: 600, timeWindow: "1 minute" });

  app.decorateRequest("session", null);
  app.decorateRequest("role", null);
  app.decorateRequest("ws", null);

  // A route without a declared access level stops the server from starting.
  app.addHook("onRoute", (r) => {
    if (r.url.startsWith("/api") && !r.config?.access) throw new Error(`Route ${r.method} ${r.url} has no access level`);
  });

  app.addHook("onRequest", async (req, reply) => {
    if (!req.url.startsWith("/api")) return;
    reply.header("cache-control", "no-store");
    const access = req.routeOptions.config?.access;
    if (!access) return; // unknown path: falls through to 404
    req.session = ctx.auth.session(req.cookies[COOKIE]);

    if (req.method !== "GET" && req.method !== "HEAD") {
      const origin = req.headers.origin;
      if (origin) {
        const expected = o.publicUrl ? new URL(o.publicUrl).host : req.headers.host;
        let host: string | null = null;
        try { host = new URL(origin).host; } catch { /* "null" origin */ }
        if (host !== expected) throw new AppError("forbidden", "This request came from a different address than the portal's own.");
      }
      if (access !== "public" && req.session && req.headers["x-csrf-token"] !== req.session.csrf) throw new AppError("forbidden", "Your session changed. Reload the page and try again.");
    }
    if (access === "public") return;
    if (!req.session) throw new AppError("unauthenticated", "Sign in to continue.");
    if (access === "user") return;

    const { user } = req.session;
    const wsId = (req.params as { ws?: string }).ws;
    if (wsId === undefined) {
      if (access !== "owner") throw new Error(`Route ${req.routeOptions.url} needs :ws for role ${access}`);
      if (!user.is_owner) throw new AppError("forbidden", "Only portal owners can do this.");
      return;
    }
    const id = /^\d{1,9}$/.test(wsId) ? Number(wsId) : -1;
    req.role = user.is_owner ? "owner" : (o.db.prepare("SELECT role FROM memberships WHERE workspace_id = ? AND user_id = ?").pluck().get(id, user.id) as Role | undefined) ?? null;
    // Not a member and does not exist look the same, so ids cannot be probed.
    if (!req.role || !workspaces.row(id)) throw new AppError("not_found", "That workspace does not exist.");
    if (ROLE_RANK[req.role] < ROLE_RANK[access]) throw new AppError("forbidden", "Your role in this workspace does not allow this.");
    req.ws = workspaces.get(id);
  });

  app.setErrorHandler((err: any, req, reply) => {
    if (err instanceof AppError) return reply.status(err.status).send({ error: err.kind, message: err.message });
    if (err.statusCode === 429) return reply.status(429).send({ error: "rate_limited", message: "Too many requests. Wait a minute and try again." });
    if (err.statusCode === 413) return reply.status(413).send({ error: "bad_request", message: "The upload is too large." });
    if (err.statusCode && err.statusCode < 500) return reply.status(err.statusCode).send({ error: "bad_request", message: "The request was not understood." });
    req.log.error({ err: { message: err.message, stack: err.stack } }, "unexpected error");
    return reply.status(500).send({ error: "internal", message: "Something failed inside the portal. The details are in its log." });
  });

  app.get("/api/health", { config: { access: "public" } }, async () => ({ ok: true }));
  accountRoutes(app, ctx);
  workspaceRoutes(app, ctx);

  const web = o.webRoot && resolve(o.webRoot);
  if (web && existsSync(web)) await app.register(fastifyStatic, { root: web, wildcard: false, index: "index.html" });
  app.setNotFoundHandler((req, reply) => {
    if (web && req.method === "GET" && !req.url.startsWith("/api") && !/\.\w+$/.test(req.url.split("?")[0]!)) return reply.sendFile("index.html");
    return reply.status(404).send({ error: "not_found", message: "Nothing is here." });
  });
  return { app, ctx };
}
