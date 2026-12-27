/**
 * @file signedLink.js
 * Kịch bản 4 - Link tra cứu có chữ ký và thời hạn.
 *
 * Link gồm ba tham số: uuid (mã đơn khó đoán), exp (thời điểm hết hạn, giây Unix)
 * và sig (HMAC-SHA256 của "uuid|exp" bằng khóa bí mật của máy chủ).
 * Sửa uuid hoặc exp làm chữ ký sai; để quá hạn thì bị từ chối dù chữ ký đúng.
 */
(function (root) {
  "use strict";

  const ELog = (root.ELog = root.ELog || {});
  const core = (ELog.core = ELog.core || {});
  const { hmacSha256Hex, timingSafeEqualHex } = core.crypto || require("./crypto");

  const Result = Object.freeze({
    OK: "OK",
    BAD_SIGNATURE: "BAD_SIGNATURE",
    REVOKED: "REVOKED",
    EXPIRED: "EXPIRED"
  });

  const payload = ({ uuid, exp }) => `${uuid}|${exp}`;

  /** Ký một link (uuid, exp) bằng khóa `secret`. */
  function sign(link, secret) {
    return hmacSha256Hex(secret, payload(link));
  }

  /**
   * Phát hành link mới cho đơn có `uuid`.
   * @param {string} uuid
   * @param {number} nowSeconds  giờ hiện tại (giây Unix)
   * @param {number} ttlSeconds  thời hạn hiệu lực
   */
  async function issue(uuid, nowSeconds, ttlSeconds, secret) {
    const link = { uuid, exp: nowSeconds + ttlSeconds };
    return { ...link, sig: await sign(link, secret) };
  }

  /**
   * Kiểm tra link: chữ ký trước -> danh sách thu hồi -> thời hạn.
   * @param {object} link
   * @param {number} nowSeconds
   * @param {string} secret
   * @param {Set<string>|string[]} [revokedSigs]  danh sách chữ ký link đã bị thu hồi
   * @returns {Promise<{valid: boolean, code: string}>}
   */
  async function verify(link, nowSeconds, secret, revokedSigs) {
    const expected = await sign(link, secret);
    if (!timingSafeEqualHex(expected, link.sig)) {
      return { valid: false, code: Result.BAD_SIGNATURE };
    }
    const isRevoked = revokedSigs instanceof Set
      ? revokedSigs.has(link.sig)
      : Array.isArray(revokedSigs) && revokedSigs.includes(link.sig);
    if (isRevoked) {
      return { valid: false, code: Result.REVOKED };
    }
    if (nowSeconds > link.exp) {
      return { valid: false, code: Result.EXPIRED };
    }
    return { valid: true, code: Result.OK };
  }

  const api = { Result, sign, issue, verify };
  core.signedLink = api;
  if (typeof module !== "undefined" && module.exports) module.exports = api;
})(typeof globalThis !== "undefined" ? globalThis : window);
