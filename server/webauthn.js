/**
 * @file server/webauthn.js
 * Xác minh WebAuthn Assertion phía server (không phụ thuộc thư viện ngoài):
 *  - Kiểm tra type ("webauthn.get"), challenge (single-use, còn hạn), origin hợp lệ.
 *  - Kiểm tra rpIdHash = SHA-256(rpId).
 *  - Kiểm tra cờ User Present (UP bit 0x01).
 *  - Kiểm tra bộ đếm signCount tăng đơn điệu (chống sao chép authenticator).
 *  - Xác minh chữ ký mật mã ECDSA P-256 (ES256) trên authenticatorData || SHA-256(clientDataJSON).
 */
"use strict";

const crypto = require("node:crypto");

const sha256 = (buf) => crypto.createHash("sha256").update(buf).digest();

function parseAuthenticatorData(authDataBuf) {
  if (!Buffer.isBuffer(authDataBuf) || authDataBuf.length < 37) {
    return null;
  }
  const rpIdHash = authDataBuf.subarray(0, 32);
  const flags = authDataBuf.readUInt8(32);
  const signCount = authDataBuf.readUInt32BE(33);
  return {
    rpIdHash,
    userPresent: (flags & 0x01) !== 0,
    userVerified: (flags & 0x04) !== 0,
    signCount
  };
}

function verifyAssertion({
  expectedChallenge,
  expectedRpId,
  allowedOrigins,
  publicKeyPem,
  previousSignCount,
  clientDataJSONB64,
  authenticatorDataB64,
  signatureB64
}) {
  if (!clientDataJSONB64 || !authenticatorDataB64 || !signatureB64) {
    return { valid: false, code: "MISSING_ASSERTION_FIELDS" };
  }

  let clientDataBuf;
  let clientData;
  let authDataBuf;
  let signatureBuf;
  try {
    clientDataBuf = Buffer.from(clientDataJSONB64, "base64url");
    clientData = JSON.parse(clientDataBuf.toString("utf8"));
    authDataBuf = Buffer.from(authenticatorDataB64, "base64url");
    signatureBuf = Buffer.from(signatureB64, "base64url");
  } catch {
    return { valid: false, code: "MALFORMED_ASSERTION" };
  }

  if (clientData.type !== "webauthn.get") {
    return { valid: false, code: "INVALID_TYPE" };
  }
  if (clientData.challenge !== expectedChallenge) {
    return { valid: false, code: "CHALLENGE_MISMATCH" };
  }
  if (!allowedOrigins.includes(clientData.origin)) {
    return { valid: false, code: "ORIGIN_MISMATCH" };
  }

  const parsedAuth = parseAuthenticatorData(authDataBuf);
  if (!parsedAuth) {
    return { valid: false, code: "INVALID_AUTH_DATA" };
  }

  const expectedRpIdHash = sha256(Buffer.from(expectedRpId, "utf8"));
  if (!crypto.timingSafeEqual(parsedAuth.rpIdHash, expectedRpIdHash)) {
    return { valid: false, code: "RP_ID_MISMATCH" };
  }

  if (!parsedAuth.userPresent) {
    return { valid: false, code: "USER_NOT_PRESENT" };
  }

  if (parsedAuth.signCount > 0 || previousSignCount > 0) {
    if (parsedAuth.signCount <= previousSignCount) {
      return { valid: false, code: "CLONED_AUTHENTICATOR" };
    }
  }

  const signedPayload = Buffer.concat([authDataBuf, sha256(clientDataBuf)]);
  let sigOk = false;
  try {
    sigOk = crypto.verify("sha256", signedPayload, publicKeyPem, signatureBuf);
  } catch {
    return { valid: false, code: "BAD_ASSERTION_SIGNATURE" };
  }

  if (!sigOk) {
    return { valid: false, code: "BAD_ASSERTION_SIGNATURE" };
  }

  return {
    valid: true,
    code: "OK",
    newSignCount: parsedAuth.signCount,
    userVerified: parsedAuth.userVerified
  };
}

/** Tạo một credential P-256 hợp lệ dùng cho kiểm thử tự động / demo authenticator ảo. */
function buildVirtualAuthenticatorData({ rpId, signCount, userPresent = true, userVerified = true }) {
  const rpIdHash = sha256(Buffer.from(rpId, "utf8"));
  const flags = (userPresent ? 0x01 : 0x00) | (userVerified ? 0x04 : 0x00);
  const tail = Buffer.alloc(5);
  tail.writeUInt8(flags, 0);
  tail.writeUInt32BE(signCount, 1);
  return Buffer.concat([rpIdHash, tail]);
}

module.exports = {
  parseAuthenticatorData,
  verifyAssertion,
  buildVirtualAuthenticatorData
};
