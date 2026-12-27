/**
 * @file server/totp.js
 * Triển khai TOTP theo chuẩn RFC 6238 (HOTP + HMAC-SHA1, chu kỳ 30 giây, 6 chữ số).
 * Dùng hoàn toàn bằng node:crypto, không phụ thuộc thư viện ngoài.
 */
"use strict";

const crypto = require("node:crypto");

const BASE32_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

function base32Encode(buffer) {
  let bits = 0;
  let value = 0;
  let out = "";
  for (const byte of buffer) {
    value = (value << 8) | byte;
    bits += 8;
    while (bits >= 5) {
      out += BASE32_ALPHABET[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  if (bits > 0) {
    out += BASE32_ALPHABET[(value << (5 - bits)) & 31];
  }
  return out;
}

function base32Decode(str) {
  const cleaned = String(str).toUpperCase().replace(/=+$/g, "").replace(/\s+/g, "");
  let bits = 0;
  let value = 0;
  const bytes = [];
  for (const ch of cleaned) {
    const idx = BASE32_ALPHABET.indexOf(ch);
    if (idx === -1) throw new Error(`Ký tự Base32 không hợp lệ: ${ch}`);
    value = (value << 5) | idx;
    bits += 5;
    if (bits >= 8) {
      bytes.push((value >>> (bits - 8)) & 0xff);
      bits -= 8;
    }
  }
  return Buffer.from(bytes);
}

function generateTotpSecret(byteLength = 20) {
  return base32Encode(crypto.randomBytes(byteLength));
}

function hotp(secretBase32, counter, digits = 6) {
  const key = base32Decode(secretBase32);
  const buf = Buffer.alloc(8);
  buf.writeBigUInt64BE(BigInt(counter), 0);
  const digest = crypto.createHmac("sha1", key).update(buf).digest();
  const offset = digest[digest.length - 1] & 0x0f;
  const codeInt =
    ((digest[offset] & 0x7f) << 24) |
    ((digest[offset + 1] & 0xff) << 16) |
    ((digest[offset + 2] & 0xff) << 8) |
    (digest[offset + 3] & 0xff);
  return String(codeInt % 10 ** digits).padStart(digits, "0");
}

function generateTotp(secretBase32, timestampSeconds = Math.floor(Date.now() / 1000), period = 30, digits = 6) {
  const counter = Math.floor(timestampSeconds / period);
  return hotp(secretBase32, counter, digits);
}

function verifyTotp(secretBase32, code, timestampSeconds = Math.floor(Date.now() / 1000), window = 1, period = 30, digits = 6) {
  const normalized = String(code || "").trim();
  if (!new RegExp(`^\\d{${digits}}$`).test(normalized)) return false;
  const baseCounter = Math.floor(timestampSeconds / period);
  for (let delta = -window; delta <= window; delta++) {
    const candidate = hotp(secretBase32, baseCounter + delta, digits);
    if (crypto.timingSafeEqual(Buffer.from(candidate), Buffer.from(normalized))) {
      return true;
    }
  }
  return false;
}

function buildOtpAuthUri({ issuer = "E-Logistics-Demo", account = "shipper.a@giaohang.example", secret }) {
  const label = encodeURIComponent(`${issuer}:${account}`);
  return `otpauth://totp/${label}?secret=${encodeURIComponent(secret)}&issuer=${encodeURIComponent(issuer)}&digits=6&period=30`;
}

module.exports = {
  base32Encode,
  base32Decode,
  generateTotpSecret,
  generateTotp,
  verifyTotp,
  buildOtpAuthUri
};
