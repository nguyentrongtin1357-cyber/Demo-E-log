/**
 * @file crypto.js
 * Nguyên liệu mật mã dùng chung, xây trên Web Crypto API (chạy được ở trình
 * duyệt lẫn Node >= 19 để kiểm thử).
 *
 *  - SHA-256      : băm chuỗi kiểm toán (hash chain).
 *  - HMAC-SHA256  : ký và kiểm tra link tra cứu.
 *  - So sánh hằng thời gian: tránh rò rỉ thông tin qua thời gian phản hồi.
 */
(function (root) {
  "use strict";

  const ELog = (root.ELog = root.ELog || {});
  const core = (ELog.core = ELog.core || {});

  function getSubtle() {
    if (root.crypto && root.crypto.subtle) return root.crypto.subtle;
    if (typeof require === "function") return require("node:crypto").webcrypto.subtle;
    throw new Error("Môi trường không hỗ trợ Web Crypto API.");
  }

  const encoder = new TextEncoder();

  /** Chuyển ArrayBuffer sang chuỗi hex thường. */
  function toHex(buffer) {
    return Array.from(new Uint8Array(buffer))
      .map((b) => b.toString(16).padStart(2, "0"))
      .join("");
  }

  /** SHA-256 của một chuỗi, trả về hex 64 ký tự. */
  async function sha256Hex(text) {
    const digest = await getSubtle().digest("SHA-256", encoder.encode(text));
    return toHex(digest);
  }

  /** HMAC-SHA256(secret, message), trả về hex 64 ký tự. */
  async function hmacSha256Hex(secret, message) {
    const subtle = getSubtle();
    const key = await subtle.importKey(
      "raw",
      encoder.encode(secret),
      { name: "HMAC", hash: "SHA-256" },
      false,
      ["sign"]
    );
    const signature = await subtle.sign("HMAC", key, encoder.encode(message));
    return toHex(signature);
  }

  /**
   * So sánh hai chuỗi hex theo thời gian không phụ thuộc vị trí khác biệt.
   * Luôn duyệt hết độ dài dài nhất.
   */
  function timingSafeEqualHex(a, b) {
    const x = String(a);
    const y = String(b);
    let diff = x.length ^ y.length;
    const len = Math.max(x.length, y.length);
    for (let i = 0; i < len; i++) {
      diff |= (x.charCodeAt(i) || 0) ^ (y.charCodeAt(i) || 0);
    }
    return diff === 0;
  }

  const api = { sha256Hex, hmacSha256Hex, timingSafeEqualHex, toHex };
  core.crypto = api;
  if (typeof module !== "undefined" && module.exports) module.exports = api;
})(typeof globalThis !== "undefined" ? globalThis : window);
