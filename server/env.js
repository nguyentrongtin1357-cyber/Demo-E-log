/**
 * @file server/env.js
 * Quản lý biến môi trường và khóa HMAC phía server (không bao giờ gửi xuống trình duyệt).
 */
"use strict";

const fs = require("node:fs");
const path = require("node:path");
const crypto = require("node:crypto");

const ROOT_DIR = path.resolve(__dirname, "..");

/** Nạp file .env đơn giản nếu tồn tại (không cần thư viện dotenv). */
function loadDotEnv(filePath = path.join(ROOT_DIR, ".env")) {
  if (!fs.existsSync(filePath)) return;
  const lines = fs.readFileSync(filePath, "utf8").split(/\r?\n/);
  for (const raw of lines) {
    const line = raw.trim();
    if (!line || line.startsWith("#")) continue;
    const eq = line.indexOf("=");
    if (eq === -1) continue;
    const key = line.slice(0, eq).trim();
    const val = line.slice(eq + 1).trim();
    if (key && !(key in process.env)) {
      process.env[key] = val;
    }
  }
}

/** Đọc HMAC_SECRET từ env hoặc sinh khóa CSPRNG 32 bytes và lưu cục bộ (gitignored). */
function resolveHmacSecret(dataDir) {
  if (process.env.HMAC_SECRET && process.env.HMAC_SECRET.length >= 16) {
    return { secret: process.env.HMAC_SECRET, source: "env" };
  }
  const keyFile = path.join(dataDir, ".hmac-key");
  if (fs.existsSync(keyFile)) {
    const saved = fs.readFileSync(keyFile, "utf8").trim();
    if (saved.length >= 32) {
      return { secret: saved, source: "local-key-file" };
    }
  }
  fs.mkdirSync(dataDir, { recursive: true });
  const generated = crypto.randomBytes(32).toString("hex");
  fs.writeFileSync(keyFile, generated, { mode: 0o600 });
  return { secret: generated, source: "generated-local-key-file" };
}

function loadServerConfig(overrides = {}) {
  loadDotEnv();
  const dataDir = overrides.dataDir || path.join(ROOT_DIR, "data");
  const dbPath = overrides.dbPath || process.env.DB_PATH || path.join(dataDir, "elog.db");
  const port = Number(overrides.port || process.env.PORT || 3000);
  const rpId = overrides.rpId || process.env.RP_ID || "localhost";
  const hmac = overrides.hmacSecret
    ? { secret: overrides.hmacSecret, source: "override" }
    : resolveHmacSecret(dataDir);

  if (dbPath !== ":memory:") {
    fs.mkdirSync(path.dirname(path.resolve(dbPath)), { recursive: true });
  }

  return Object.freeze({
    rootDir: ROOT_DIR,
    dataDir,
    dbPath,
    port,
    rpId,
    hmacSecret: hmac.secret,
    hmacSecretSource: hmac.source
  });
}

module.exports = { loadServerConfig };
