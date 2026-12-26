import type { FastifyInstance, FastifyReply, FastifyRequest } from "fastify";
import * as S from "../../../shared/schemas.ts";
import type { WorkspaceDetail, WorkspaceSummary } from "../../../shared/types.ts";
import type { Ctx } from "../app.ts";
import { toCsv } from "../audit/index.ts";
import { AppError } from "../errors.ts";
import { collapse, rulesOf } from "../services/rules.ts";
import { readState } from "../services/state.ts";
import { list, type WorkspaceRow } from "../services/workspaces.ts";

export function workspaceRoutes(app: FastifyInstance, ctx: Ctx) {
  const { audit, db, parse, actor, workspaces, peers, tunnels, importer, setups, firewall } = ctx;
  const need = (access: "owner" | "admin" | "operator" | "readonly" | "user", bodyLimit?: number) => ({ config: { access }, ...(bodyLimit && { bodyLimit }) });
  const params = (r: FastifyRequest) => r.params as Record<string, string>;
  const peerKey = (r: FastifyRequest) => {
    const pk = Buffer.from(params(r).pk!, "base64url").toString("base64");
    return parse(S.wgKey, pk);
  };
  /** Names for the audit log come from the last state read, which is enough to recognise the target later. */
  const before = (r: FastifyRequest, pk: string) => {
    const cfg = r.ws!.lastConfig, p = cfg?.peers.find((x) => x.publicKey === pk);
    return { name: p?.descr || pk, peer: p, rules: p && cfg ? collapse(rulesOf(cfg, pk), p.descr) : [] };
  };
  const run = <T>(r: FastifyRequest, action: string, target: string, detail: Record<string, unknown>, fn: () => Promise<T>) =>
    audit.around(actor(r), { workspace: r.ws!.row, action, target, detail }, fn);

  // ---- workspaces ----
  app.get("/api/workspaces", need("user"), async (req): Promise<WorkspaceSummary[]> => {
    const u = req.session!.user;
    const rows = u.is_owner ? workspaces.rows().map((r) => ({ ...r, role: "owner" as const }))
      : db.prepare("SELECT w.*, m.role FROM workspaces w JOIN memberships m ON m.workspace_id = w.id WHERE m.user_id = ? ORDER BY w.name").all(u.id) as (WorkspaceRow & { role: "admin" })[];
    return rows.map((r) => ({ id: r.id, name: r.name, colour: r.colour, role: r.role }));
  });
  app.post("/api/workspaces/test", need("owner"), async (req) => {
    const b = parse(S.testConnection, req.body);
    const saved = b.workspaceId !== undefined ? workspaces.row(b.workspaceId) : undefined;
    // A stored key is only ever sent to the address it was saved for.
    const key = b.apiKey ?? (saved && saved.url === b.url ? workspaces.apiKey(saved) : undefined);
    if (!key) throw new AppError("bad_request", "Enter the API key to test this address.");
    const be = workspaces.connect(b.url, key, b.ca);
    try { return { checks: await be.check() }; } finally { void be.close(); }
  });
  app.post("/api/workspaces", need("owner"), async (req) => {
    const b = parse(S.newWorkspace, req.body), id = workspaces.create(b);
    audit.write(actor(req), { workspace: { id, name: b.name }, action: "workspace.create", target: b.name, detail: { url: b.url, ownCertificateAuthority: !!b.ca } });
    return { id };
  });
  // ---- setup script ----
  app.post("/api/setups", need("owner"), async (req) => {
    const s = setups.start(parse(S.newSetup, req.body));
    audit.write(actor(req), { action: "workspace.setup_start", target: s.name, detail: { url: s.url } });
    return s;
  });
  app.get("/api/setups/:id", need("owner"), async (req) => setups.get(params(req).id!));
  app.post("/api/setups/:id/finish", need("owner"), async (req) => {
    const { workspace: w, checks } = await setups.finish(params(req).id!, parse(S.setupCode, req.body).code);
    if (w) audit.write(actor(req), { workspace: { id: w.id, name: w.name }, action: "workspace.create", target: w.name, detail: { url: w.url, withSetupScript: true } });
    return { id: w?.id ?? null, checks };
  });
  app.get("/api/workspaces/:ws/repair", need("owner"), async (req) => ({ script: setups.repairScript(req.ws!.row) }));
  app.get("/api/workspaces/:ws/undo", need("owner"), async (req) => ({ script: setups.undoScript(req.ws!.row) }));
  app.post("/api/workspaces/:ws/repair", need("owner"), async (req) => {
    const r = await setups.repair(req.ws!.row, parse(S.setupCode, req.body).code);
    if (r.ok) audit.write(actor(req), { workspace: req.ws!.row, action: "workspace.repair", target: req.ws!.row.name, detail: null });
    return r;
  });
  app.get("/api/workspaces/:ws", need("readonly"), async (req): Promise<WorkspaceDetail> => {
    const r = req.ws!.row;
    return {
      id: r.id, name: r.name, colour: r.colour, role: req.role!, url: r.url, hasCa: !!r.ca, endpointHost: r.endpoint_host,
      dns: list(r.dns) ?? [], clientRoutes: list(r.client_routes) ?? [], keepalive: r.keepalive,
    };
  });
  app.patch("/api/workspaces/:ws", need("owner"), async (req) => {
    const b = parse(S.editWorkspace, req.body), row = req.ws!.row;
    if (b.url !== undefined && b.url !== row.url && !b.apiKey) throw new AppError("bad_request", "Enter the API key again when changing the firewall's address.");
    const { apiKey, ca, ...detail } = b;
    workspaces.updateConnection(row.id, b);
    audit.write(actor(req), { workspace: { id: row.id, name: b.name ?? row.name }, action: "workspace.update", target: row.name, detail: { ...detail, credentialReplaced: !!apiKey, certificateChanged: ca !== undefined } });
    return { ok: true };
  });
  app.patch("/api/workspaces/:ws/defaults", need("admin"), async (req) => {
    const b = parse(S.workspaceDefaults, req.body);
    workspaces.updateDefaults(req.ws!.row.id, b);
    audit.write(actor(req), { workspace: req.ws!.row, action: "workspace.defaults", target: req.ws!.row.name, detail: b });
    return { ok: true };
  });
  app.delete("/api/workspaces/:ws", need("owner"), async (req) => {
    const row = req.ws!.row;
    workspaces.remove(row.id);
    audit.write(actor(req), { workspace: row, action: "workspace.remove", target: row.name, detail: { url: row.url } });
    return { ok: true };
  });
  app.get("/api/workspaces/:ws/state", need("readonly"), async (req) => readState(req.ws!, workspaces));

  // ---- tunnels ----
  app.post("/api/workspaces/:ws/wireguard/enable", need("admin"), async (req) => run(req, "wireguard.enable", req.ws!.row.name, {}, () => tunnels.enableWireguard(req.ws!)));
  app.post("/api/workspaces/:ws/tunnels", need("admin"), async (req) => {
    const b = parse(S.newTunnel, req.body);
    return run(req, "tunnel.create", b.descr, { ...b }, () => tunnels.create(req.ws!, b));
  });
  app.patch("/api/workspaces/:ws/tunnels/:name", need("admin"), async (req) => {
    const b = parse(S.editTunnel, req.body), n = params(req).name!;
    const t = req.ws!.lastConfig?.tunnels.find((x) => x.name === n);
    const was = t && Object.fromEntries((["descr", "enabled", "listenPort", "mtu", "addresses"] as const).filter((k) => b[k] !== undefined).map((k) => [k, t[k]]));
    return run(req, b.regenerateKey ? "tunnel.regenerate_key" : "tunnel.update", t?.descr || n, { tunnel: n, before: was ?? null, after: b }, () => tunnels.update(req.ws!, n, b));
  });
  app.delete("/api/workspaces/:ws/tunnels/:name", need("admin"), async (req) => {
    const n = params(req).name!, t = req.ws!.lastConfig?.tunnels.find((x) => x.name === n);
    return run(req, "tunnel.remove", t?.descr || n, { tunnel: n, listenPort: t?.listenPort, addresses: t?.addresses }, () => tunnels.remove(req.ws!, n));
  });

  // ---- peers ----
  app.post("/api/workspaces/:ws/peers", need("operator"), async (req) => {
    const b = parse(S.newPeer, req.body), detail: Record<string, unknown> = { tunnel: b.tunnel, rules: b.rules };
    return run(req, "peer.create", b.name, detail, async () => {
      const r = await peers.create(req.ws!, b);
      Object.assign(detail, { publicKey: r.publicKey, allowedIps: r.allowedIps });
      return r;
    });
  });
  const P = "/api/workspaces/:ws/peers/:pk";
  app.patch(P, need("operator"), async (req) => {
    const b = parse(S.editPeer, req.body), pk = peerKey(req), was = before(req, pk);
    const action = Object.keys(b).join() === "enabled" ? (b.enabled ? "peer.enable" : "peer.disable") : "peer.update";
    const old = was.peer && { name: was.peer.descr, enabled: was.peer.enabled, allowedIps: was.peer.allowedIps, endpoint: was.peer.endpoint, port: was.peer.port, keepalive: was.peer.keepalive };
    const changed = old && Object.fromEntries(Object.entries(old).filter(([k]) => k in b));
    return run(req, action, was.name, { publicKey: pk, before: changed ?? null, after: b }, () => peers.update(req.ws!, pk, b));
  });
  app.delete(P, need("operator"), async (req) => {
    const pk = peerKey(req), was = before(req, pk);
    return run(req, "peer.remove", was.name, { publicKey: pk, allowedIps: was.peer?.allowedIps, rules: was.rules }, () => peers.remove(req.ws!, pk));
  });
  app.put(`${P}/rules`, need("operator"), async (req) => {
    const rules = parse(S.ruleSpecs, req.body), pk = peerKey(req), was = before(req, pk);
    return run(req, "peer.rules", was.name, { publicKey: pk, before: was.rules, after: rules }, () => peers.setRules(req.ws!, pk, rules));
  });
  app.post(`${P}/regenerate`, need("operator"), async (req) => {
    const pk = peerKey(req), detail: Record<string, unknown> = { oldPublicKey: pk };
    return run(req, "peer.regenerate_key", before(req, pk).name, detail, async () => {
      const r = await peers.regenerate(req.ws!, pk);
      detail.publicKey = r.publicKey;
      return r;
    });
  });
  app.put(`${P}/key`, need("operator"), async (req) => {
    const b = parse(S.supplyKey, req.body), pk = peerKey(req);
    await run(req, "peer.supply_key", before(req, pk).name, { publicKey: pk }, () => peers.supplyKey(req.ws!, pk, b.privateKey, b.psk));
    return { ok: true };
  });
  app.get(`${P}/config`, need("operator"), async (req, reply) => {
    const pk = peerKey(req);
    const c = await run(req, "peer.config_download", before(req, pk).name, { publicKey: pk }, () => peers.clientConfig(req.ws!, pk));
    return reply.type("text/plain; charset=utf-8").header("content-disposition", `attachment; filename="${c.filename}"`).send(c.text);
  });
  app.get(`${P}/qr`, need("operator"), async (req, reply) => {
    const pk = peerKey(req);
    const svg = await run(req, "peer.qr_view", before(req, pk).name, { publicKey: pk }, () => peers.qr(req.ws!, pk));
    return reply.type("image/svg+xml").send(svg);
  });

  // ---- firewall rules and address lists ----
  const W = "/api/workspaces/:ws";
  const ruleBefore = (r: FastifyRequest, tracker: number) => {
    const x = r.ws!.lastConfig?.rules.find((y) => y.tracker === tracker);
    return { target: x?.descr || `Rule ${tracker}`, was: x && { interfaces: x.interfaces, action: x.type, protocol: x.protocol ?? "any", source: x.source, destination: x.destination, port: x.destinationPort ?? "", log: x.log, enabled: !x.disabled, descr: x.descr } };
  };
  const tracker = (r: FastifyRequest) => { const n = Number(params(r).tracker); if (!Number.isSafeInteger(n)) throw new AppError("bad_request", "That is not a rule."); return n; };
  app.post(`${W}/rules`, need("admin"), async (req) => {
    const b = parse(S.newRule, req.body);
    return run(req, "rule.create", b.descr || `${b.source} to ${b.destination}`, { ...b }, () => firewall.createRule(req.ws!, b));
  });
  app.patch(`${W}/rules/:tracker`, need("admin"), async (req) => {
    const b = parse(S.editRule, req.body), t = tracker(req), { target, was } = ruleBefore(req, t);
    return run(req, "rule.update", target, { tracker: t, before: was ?? null, after: b }, () => firewall.updateRule(req.ws!, t, b));
  });
  app.delete(`${W}/rules/:tracker`, need("admin"), async (req) => {
    const t = tracker(req), { target, was } = ruleBefore(req, t);
    return run(req, "rule.remove", target, { tracker: t, ...was }, () => firewall.removeRule(req.ws!, t));
  });
  const aliasBefore = (r: FastifyRequest) => { const a = r.ws!.lastConfig?.aliases.find((x) => x.name === params(r).name); return a ? { descr: a.descr, entries: a.entries } : null; };
  app.post(`${W}/aliases`, need("admin"), async (req) => {
    const b = parse(S.newAlias, req.body);
    return run(req, "alias.create", b.name, { ...b }, () => firewall.createAlias(req.ws!, b));
  });
  app.patch(`${W}/aliases/:name`, need("admin"), async (req) => {
    const b = parse(S.editAlias, req.body), n = params(req).name!;
    return run(req, "alias.update", n, { before: aliasBefore(req), after: b }, () => firewall.updateAlias(req.ws!, n, b));
  });
  app.delete(`${W}/aliases/:name`, need("admin"), async (req) => {
    const n = params(req).name!;
    return run(req, "alias.remove", n, { ...aliasBefore(req) }, () => firewall.removeAlias(req.ws!, n));
  });

  // ---- import ----
  const UPLOAD = 6 * 1024 * 1024;
  app.post("/api/workspaces/:ws/import/preview", need("admin", UPLOAD), async (req) => importer.preview(req.ws!, parse(S.importPreview, req.body).files));
  app.post("/api/workspaces/:ws/import/commit", need("admin", UPLOAD), async (req) => {
    const b = parse(S.importCommit, req.body), detail: Record<string, unknown> = { files: b.files.map((f) => f.name) };
    return run(req, "workspace.import", req.ws!.row.name, detail, async () => {
      const r = await importer.commit(req.ws!, b);
      Object.assign(detail, { peersWithKeys: r.keys, rulesTakenOver: r.rules, renamed: r.renamed });
      return r;
    });
  });

  // ---- audit ----
  const filters = (req: FastifyRequest) => {
    const q = req.query as Record<string, string | undefined>;
    return { q: q.q?.slice(0, 100), action: q.action?.slice(0, 40), result: q.result === "ok" || q.result === "failed" ? q.result : undefined, since: Number(q.since) || undefined, before: Number(q.before) || undefined };
  };
  const chosen = (req: FastifyRequest) => {
    const w = (req.query as Record<string, string | undefined>).workspace;
    if (!w) return undefined;
    if (w === "none") return w;
    if (!/^\d{1,9}$/.test(w)) throw new AppError("bad_request", "That is not a workspace.");
    return Number(w);
  };
  const csv = (reply: FastifyReply, rows: Parameters<typeof toCsv>[0]) => reply.type("text/csv; charset=utf-8").header("content-disposition", 'attachment; filename="audit-log.csv"').send(toCsv(rows));
  app.get("/api/workspaces/:ws/audit", need("readonly"), async (req) => audit.query({ ...filters(req), workspaceId: req.ws!.row.id, limit: 100 }));
  app.get("/api/workspaces/:ws/audit.csv", need("admin"), async (req, reply) => csv(reply, audit.query({ ...filters(req), workspaceId: req.ws!.row.id, limit: 50_000 })));
  app.get("/api/audit", need("owner"), async (req) => audit.query({ ...filters(req), workspaceId: chosen(req), limit: 100 }));
  app.get("/api/audit/removed-workspaces", need("owner"), async () => audit.removedWorkspaces());
  app.get("/api/audit.csv", need("owner"), async (req, reply) => csv(reply, audit.query({ ...filters(req), workspaceId: chosen(req), limit: 50_000 })));
}
