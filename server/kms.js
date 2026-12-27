/**
 * @file server/kms.js
 * Lớp trừu tượng quản lý khóa (KMS/HSM-ready Key Provider):
 *  - Hỗ trợ `kid` (Key ID) và danh sách khóa cũ để xoay vòng khóa (key rotation).
 *  - Chế độ `local-envelope`: khóa ký HMAC được mã hóa lưu trữ (AES-256-GCM).
 *  - Chế độ `env`: nạp khóa từ biến môi trường (HMAC_SECRET, HMAC_PREVIOUS_SECRETS).
 *  - Giao diện thống nhất để thay thế bằng AWS KMS / Cloud KMS / HSM phía server.
 */
"use strict";

const fs = require("node:fs");
const path = require("node:path");
const crypto = require("node:crypto");

const AAD = Buffer.from("elog-hmac-key-envelope-v1");

function encryptEnvelope(plainKeyHex, masterKeyBuf) {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv("aes-256-gcm", masterKeyBuf, iv);
  cipher.setAAD(AAD);
  const encrypted = Buffer.concat([cipher.update(plainKeyHex, "utf8"), cipher.final()]);
  const tag = cipher.getAuthTag();
  return JSON.stringify({
    v: 1,
    alg: "aes-256-gcm",
    iv: iv.toString("base64url"),
    tag: tag.toString("base64url"),
    ct: encrypted.toString("base64url")
  });
}

function decryptEnvelope(rawJson, masterKeyBuf) {
  const env = JSON.parse(rawJson);
  const decipher = crypto.createDecipheriv("aes-256-gcm", masterKeyBuf, Buffer.from(env.iv, "base64url"));
  decipher.setAAD(AAD);
  decipher.setAuthTag(Buffer.from(env.tag, "base64url"));
  const plain = Buffer.concat([decipher.update(Buffer.from(env.ct, "base64url")), decipher.final()]);
  return plain.toString("utf8");
}

function deriveMasterKey(dataDir, envMasterKey) {
  if (envMasterKey && envMasterKey.length >= 16) {
    return { key: crypto.createHash("sha256").update(envMasterKey).digest(), source: "env-master-key" };
  }
  const masterFile = path.join(dataDir, ".kms-master-key");
  if (fs.existsSync(masterFile)) {
    const raw = fs.readFileSync(masterFile, "utf8").trim();
    if (raw.length === 64) {
      return { key: Buffer.from(raw, "hex"), source: "local-master-key" };
    }
  }
  fs.mkdirSync(dataDir, { recursive: true });
  const generated = crypto.randomBytes(32);
  fs.writeFileSync(masterFile, generated.toString("hex"), { mode: 0o600 });
  return { key: generated, source: "generated-local-master-key" };
}

function createKeyId(secret) {
  return "k-" + crypto.createHash("sha256").update(secret).digest("hex").slice(0, 8);
}

function createKmsProvider({ dataDir, hmacSecretOverride, envSecret, previousSecrets = [], envMasterKey, mode }) {
  // Chế độ override (kiểm thử) hoặc env
  if (hmacSecretOverride) {
    const active = { kid: createKeyId(hmacSecretOverride), secret: hmacSecretOverride };
    return buildProvider("override", active, []);
  }
  if (mode === "env" || (envSecret && envSecret.length >= 16)) {
    const active = { kid: createKeyId(envSecret), secret: envSecret };
    const previous = previousSecrets.filter(Boolean).map((s) => ({ kid: createKeyId(s), secret: s }));
    return buildProvider("env", active, previous);
  }

  // Chế độ mặc định: local-envelope (AES-256-GCM)
  const master = deriveMasterKey(dataDir, envMasterKey);
  const envelopeFile = path.join(dataDir, "hmac-key.envelope.json");
  let secret;
  if (fs.existsSync(envelopeFile)) {
    secret = decryptEnvelope(fs.readFileSync(envelopeFile, "utf8"), master.key);
  } else {
    secret = crypto.randomBytes(32).toString("hex");
    fs.mkdirSync(dataDir, { recursive: true });
    fs.writeFileSync(envelopeFile, encryptEnvelope(secret, master.key), { mode: 0o600 });
  }
  const active = { kid: createKeyId(secret), secret };
  return buildProvider(`local-envelope(${master.source})`, active, []);
}

function buildProvider(source, activeKey, previousKeys) {
  const allKeys = [activeKey, ...previousKeys];

  function hmacHex(secret, message) {
    return crypto.createHmac("sha256", secret).update(message).digest("hex");
  }

  function timingSafeEqualHex(a, b) {
    const ba = Buffer.from(String(a), "utf8");
    const bb = Buffer.from(String(b), "utf8");
    if (ba.length !== bb.length) return false;
    return crypto.timingSafeEqual(ba, bb);
  }

  return Object.freeze({
    source,
    getActiveKeyMeta: () => ({ kid: activeKey.kid, source, rotatedKeysCount: previousKeys.length }),
    getActiveSecret: () => activeKey.secret,
    getAllSecrets: () => allKeys.map((k) => k.secret),
    sign(message) {
      return { kid: activeKey.kid, sig: hmacHex(activeKey.secret, message) };
    },
    verify(message, sigHex) {
      for (const k of allKeys) {
        const expected = hmacHex(k.secret, message);
        if (timingSafeEqualHex(expected, sigHex)) {
          return { valid: true, kid: k.kid };
        }
      }
      return { valid: false, kid: null };
    }
  });
}

module.exports = { createKmsProvider };
