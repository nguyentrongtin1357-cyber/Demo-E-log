/**
 * @file server/db.js
 * Tầng lưu trữ SQLite bền vững dùng node:sqlite (DatabaseSync) tích hợp sẵn trong Node.js.
 */
"use strict";

const { DatabaseSync } = require("node:sqlite");
const totp = require("./totp");

function createDatabase(dbPath) {
  const db = new DatabaseSync(dbPath);
  db.exec("PRAGMA journal_mode = WAL;");
  db.exec("PRAGMA foreign_keys = ON;");

  db.exec(`
    CREATE TABLE IF NOT EXISTS access_logs (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      time_label TEXT NOT NULL,
      requester TEXT NOT NULL,
      order_id TEXT NOT NULL,
      decision TEXT NOT NULL,
      code TEXT NOT NULL,
      is_legacy INTEGER NOT NULL DEFAULT 0,
      created_at INTEGER NOT NULL
    );

    CREATE TABLE IF NOT EXISTS kv_state (
      key TEXT PRIMARY KEY,
      value TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS totp_accounts (
      account TEXT PRIMARY KEY,
      secret_base32 TEXT NOT NULL,
      created_at INTEGER NOT NULL
    );

    CREATE TABLE IF NOT EXISTS sessions (
      sid TEXT PRIMARY KEY,
      method TEXT NOT NULL,
      domain TEXT NOT NULL,
      is_new_device INTEGER NOT NULL DEFAULT 0,
      mode TEXT NOT NULL,
      created_at INTEGER NOT NULL
    );

    CREATE TABLE IF NOT EXISTS payout_requests (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      sid TEXT NOT NULL,
      status TEXT NOT NULL,
      hold_hours INTEGER NOT NULL,
      created_at INTEGER NOT NULL
    );

    CREATE TABLE IF NOT EXISTS webauthn_challenges (
      challenge TEXT PRIMARY KEY,
      rp_id TEXT NOT NULL,
      purpose TEXT NOT NULL DEFAULT 'get',
      expires_at INTEGER NOT NULL
    );

    CREATE TABLE IF NOT EXISTS webauthn_credentials (
      credential_id TEXT PRIMARY KEY,
      account TEXT NOT NULL,
      public_key_pem TEXT NOT NULL,
      sign_count INTEGER NOT NULL DEFAULT 0,
      created_at INTEGER NOT NULL
    );

    CREATE TABLE IF NOT EXISTS cod_blocks (
      seq INTEGER PRIMARY KEY AUTOINCREMENT,
      step TEXT NOT NULL,
      content TEXT NOT NULL,
      prev_hash TEXT NOT NULL,
      hash TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS cod_checkpoints (
      id INTEGER PRIMARY KEY CHECK (id = 1),
      checkpoint_hash TEXT NOT NULL,
      updated_at INTEGER NOT NULL
    );

    CREATE TABLE IF NOT EXISTS tracking_links (
      order_id TEXT PRIMARY KEY,
      uuid TEXT NOT NULL,
      exp INTEGER NOT NULL,
      sig TEXT NOT NULL,
      issued_at INTEGER NOT NULL
    );

    CREATE TABLE IF NOT EXISTS revoked_links (
      sig TEXT PRIMARY KEY,
      revoked_at INTEGER NOT NULL
    );
  `);

  const DEMO_ACCOUNT = "shipper.a@giaohang.example";
  const existingTotp = db.prepare("SELECT secret_base32 FROM totp_accounts WHERE account = ?").get(DEMO_ACCOUNT);
  if (!existingTotp) {
    db.prepare("INSERT INTO totp_accounts (account, secret_base32, created_at) VALUES (?, ?, ?)").run(
      DEMO_ACCOUNT,
      totp.generateTotpSecret(),
      Math.floor(Date.now() / 1000)
    );
  }

  function getKv(key, fallback = null) {
    const row = db.prepare("SELECT value FROM kv_state WHERE key = ?").get(key);
    return row ? row.value : fallback;
  }

  function setKv(key, value) {
    db.prepare(`
      INSERT INTO kv_state (key, value) VALUES (?, ?)
      ON CONFLICT(key) DO UPDATE SET value = excluded.value
    `).run(key, String(value));
  }

  return {
    db,
    DEMO_ACCOUNT,
    getKv,
    setKv,
    close: () => db.close()
  };
}

module.exports = { createDatabase };
