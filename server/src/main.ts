import { buildApp } from "./app.ts";
import { Vault } from "./crypto/vault.ts";
import { openDb } from "./db/index.ts";

const env = process.env;
const flag = (v: string | undefined, d: boolean) => (v === undefined || v === "" ? d : /^(1|true|yes)$/i.test(v));

try {
  if (env.PUBLIC_URL && !/^https?:$/.test(URL.parse(env.PUBLIC_URL)?.protocol ?? "")) throw new Error("PUBLIC_URL must be a full address, for example https://wg.example.com");
  const vault = Vault.fromEnv(env);
  const db = openDb(env.DATABASE_PATH ?? "data/portal.db", vault);
  const { app, ctx } = await buildApp({
    db, vault, cookieSecure: flag(env.COOKIE_SECURE, true), publicUrl: env.PUBLIC_URL || null,
    trustProxy: env.TRUST_PROXY && !/^(0|false|no)$/i.test(env.TRUST_PROXY) ? (/^(1|true|yes)$/i.test(env.TRUST_PROXY) ? true : env.TRUST_PROXY) : false,
    webRoot: env.WEB_ROOT ?? "dist/web", logger: true,
  });
  await app.listen({ host: env.HOST ?? "0.0.0.0", port: Number(env.PORT ?? 8080) });
  if (ctx.auth.setupToken) console.log(`\n  First run: open the portal and use this setup token to create the first owner:\n\n    ${ctx.auth.setupToken}\n`);
  for (const sig of ["SIGINT", "SIGTERM"] as const) process.once(sig, () => {
    // Requests in progress may finish. The reverse proxy keeps their connections open afterwards, which would hold up the exit.
    setInterval(() => app.server.closeIdleConnections(), 200).unref();
    void app.close().then(() => { db.close(); process.exit(0); });
  });
} catch (e: any) {
  console.error(`The portal could not start: ${e.message}`);
  process.exit(1);
}
