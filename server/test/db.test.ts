import Database from "better-sqlite3";
import { randomBytes } from "node:crypto";
import { existsSync, mkdtempSync, rmSync, statSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, expect, it } from "vitest";
import { Vault } from "../src/crypto/vault.ts";
import { openDb } from "../src/db/index.ts";

let dir: string, path: string;
const vault = new Vault(randomBytes(32));
beforeEach(() => { dir = mkdtempSync(join(tmpdir(), "wgp-db-")); path = join(dir, "portal.db"); });
afterEach(() => rmSync(dir, { recursive: true }));
const version = (p: string) => { const d = new Database(p); try { return d.pragma("user_version", { simple: true }) as number; } finally { d.close(); } };

it("keeps a copy of the database before updating it", () => {
  let db = openDb(path, vault);
  const latest = db.pragma("user_version", { simple: true });
  db.prepare("INSERT INTO users (username, password_hash, created_at) VALUES ('sara', 'x', 0)").run();
  db.exec("DROP TABLE setups; PRAGMA user_version = 1"); // as version 1 left it
  db.close();
  expect(existsSync(`${path}.v1.bak`)).toBe(false);

  db = openDb(path, vault);
  expect(db.pragma("user_version", { simple: true })).toBe(latest);
  expect(db.prepare("SELECT username FROM users").pluck().all()).toEqual(["sara"]);
  db.close();
  expect(version(`${path}.v1.bak`)).toBe(1);
  expect(statSync(`${path}.v1.bak`).mode & 0o777).toBe(0o600);
  const copy = new Database(`${path}.v1.bak`);
  expect(copy.prepare("SELECT username FROM users").pluck().all()).toEqual(["sara"]);
  copy.close();
});

it("refuses a database from a newer version and leaves it alone", () => {
  const db = openDb(path, vault); db.pragma("user_version = 999"); db.close();
  expect(() => openDb(path, vault)).toThrow(/newer version/);
  expect(version(path)).toBe(999);
});
