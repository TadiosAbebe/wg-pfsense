import Database from "better-sqlite3";
import { chmodSync, mkdirSync, rmSync } from "node:fs";
import { dirname } from "node:path";
import type { Vault } from "../crypto/vault.ts";

const MIGRATIONS = [`
CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE users (
  id INTEGER PRIMARY KEY, username TEXT NOT NULL UNIQUE COLLATE NOCASE, password_hash TEXT NOT NULL,
  is_owner INTEGER NOT NULL DEFAULT 0, disabled INTEGER NOT NULL DEFAULT 0,
  totp_secret TEXT, totp_enabled INTEGER NOT NULL DEFAULT 0, totp_last_step INTEGER NOT NULL DEFAULT 0, created_at INTEGER NOT NULL);
CREATE TABLE recovery_codes (user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE, hash TEXT NOT NULL, PRIMARY KEY (user_id, hash));
CREATE TABLE sessions (
  id_hash TEXT PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  csrf TEXT NOT NULL, created_at INTEGER NOT NULL, last_seen INTEGER NOT NULL);
CREATE TABLE workspaces (
  id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL UNIQUE COLLATE NOCASE, colour TEXT NOT NULL, url TEXT NOT NULL,
  api_key TEXT NOT NULL, ca TEXT, endpoint_host TEXT NOT NULL DEFAULT '', dns TEXT NOT NULL DEFAULT '[]',
  client_routes TEXT NOT NULL DEFAULT '["0.0.0.0/0","::/0"]', keepalive INTEGER NOT NULL DEFAULT 25, created_at INTEGER NOT NULL);
CREATE TABLE memberships (
  workspace_id INTEGER NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE, user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  role TEXT NOT NULL CHECK (role IN ('readonly','operator','admin')), PRIMARY KEY (workspace_id, user_id));
CREATE TABLE tunnel_settings (
  workspace_id INTEGER NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE, tunnel TEXT NOT NULL,
  endpoint_host TEXT NOT NULL DEFAULT '', endpoint_port INTEGER, dns TEXT, client_routes TEXT, PRIMARY KEY (workspace_id, tunnel));
CREATE TABLE peer_data (
  workspace_id INTEGER NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE, public_key TEXT NOT NULL,
  private_key TEXT, psk TEXT, dns TEXT, client_routes TEXT, mtu INTEGER, updated_at INTEGER NOT NULL, PRIMARY KEY (workspace_id, public_key));
CREATE TABLE audit (
  id INTEGER PRIMARY KEY AUTOINCREMENT, at INTEGER NOT NULL, workspace_id INTEGER, workspace_name TEXT, user_id INTEGER, username TEXT NOT NULL,
  ip TEXT NOT NULL, action TEXT NOT NULL, target TEXT NOT NULL, detail TEXT, result TEXT NOT NULL, error TEXT);
CREATE INDEX audit_ws ON audit (workspace_id, id);
CREATE TRIGGER audit_no_update BEFORE UPDATE ON audit BEGIN SELECT RAISE(ABORT, 'audit log is append-only'); END;
CREATE TRIGGER audit_no_delete BEFORE DELETE ON audit BEGIN SELECT RAISE(ABORT, 'audit log is append-only'); END;
`, `
CREATE TABLE setups (
  id TEXT PRIMARY KEY, name TEXT NOT NULL, colour TEXT NOT NULL, url TEXT NOT NULL, endpoint_host TEXT NOT NULL,
  api_key TEXT NOT NULL, created_at INTEGER NOT NULL);
`];

export type Db = Database.Database;

export function openDb(path: string, vault: Vault): Db {
  if (path !== ":memory:") mkdirSync(dirname(path), { recursive: true, mode: 0o700 });
  const db = new Database(path);
  if (path !== ":memory:") chmodSync(path, 0o600);
  db.pragma("journal_mode = WAL");
  db.pragma("foreign_keys = ON");
  const from = db.pragma("user_version", { simple: true }) as number;
  if (from > MIGRATIONS.length) {
    db.close();
    throw new Error("This database was last used by a newer version of the portal. Deploy that version again, or restore a backup made before the update.");
  }
  if (from > 0 && from < MIGRATIONS.length && path !== ":memory:") {
    const copy = `${path}.v${from}.bak`;
    rmSync(copy, { force: true }); // left by an update that did not finish; the database itself is unchanged since
    db.prepare("VACUUM INTO ?").run(copy);
    chmodSync(copy, 0o600);
  }
  for (let v = from; v < MIGRATIONS.length; v++) {
    db.transaction(() => { db.exec(MIGRATIONS[v]!); db.pragma(`user_version = ${v + 1}`); })();
  }
  // Refuse to start with the wrong key rather than failing later on each secret.
  const check = db.prepare("SELECT value FROM meta WHERE key = 'key_check'").pluck().get() as string | undefined;
  if (!check) db.prepare("INSERT INTO meta VALUES ('key_check', ?)").run(vault.seal("ok", "key_check"));
  else {
    try { vault.open(check, "key_check"); } catch { throw new Error("The master key does not match this database. Restore the original MASTER_KEY."); }
  }
  return db;
}
