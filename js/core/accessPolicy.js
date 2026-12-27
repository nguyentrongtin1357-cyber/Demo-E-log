/**
 * @file accessPolicy.js
 * Kịch bản 1 - Chống lộ địa chỉ và số điện thoại.
 *
 * Quyết định "ai được xem gì" là HÀM THUẦN: nhận ngữ cảnh, trả quyết định kèm
 * mã lý do. Giao diện tự chuyển mã lý do thành câu chữ hiển thị.
 *
 * Mô hình: ABAC (Attribute-Based Access Control). Quyền phụ thuộc vào thuộc tính
 * của người truy vấn (là shipper nào), của đơn (trạng thái, shipper phụ trách)
 * và của ngữ cảnh (khoảng cách tới điểm giao).
 */
(function (root) {
  "use strict";

  const ELog = (root.ELog = root.ELog || {});
  const core = (ELog.core = ELog.core || {});
  const config = ELog.config || require("../config");

  /** Mã quyết định. */
  const Decision = Object.freeze({ ALLOW: "allow", PARTIAL: "partial", DENY: "deny" });

  /** Mã lý do. */
  const Reason = Object.freeze({
    OK: "OK",
    NOT_ASSIGNED: "NOT_ASSIGNED",
    WRONG_STATUS: "WRONG_STATUS",
    INVALID_LOCATION: "INVALID_LOCATION",
    TOO_FAR: "TOO_FAR",
    RATE_LIMITED: "RATE_LIMITED",
    NO_CHECK: "NO_CHECK"
  });

  /** Cập nhật số lần truy vấn bị từ chối liên tiếp (allow/partial sẽ đặt lại về 0). */
  function nextDenialCount(currentCount, decision) {
    return decision === Decision.DENY ? currentCount + 1 : 0;
  }

  /** Kiểm tra đã vượt ngưỡng chống dò mã hàng loạt hay chưa. */
  function isRateLimited(consecutiveDenials, maxAttempts = config.MAX_DENIED_ATTEMPTS) {
    return consecutiveDenials >= maxAttempts;
  }

  /**
   * Chuyển chuỗi người dùng nhập thành khoảng cách hợp lệ (m).
   * @returns {number|null} null nếu rỗng, không phải số hoặc âm.
   */
  function parseDistance(raw) {
    const text = String(raw).trim();
    if (text === "") return null;
    const value = Number(text);
    return Number.isFinite(value) && value >= 0 ? value : null;
  }

  /**
   * Hệ thống SAU khi bảo vệ.
   * Thứ tự kiểm tra: đúng shipper -> đúng trạng thái -> vị trí hợp lệ -> trong bán kính.
   *
   * @param {{order: object, requester: string, status: string, distanceM: number|null}} ctx
   * @returns {{decision: string, code: string, visibleFields: string[]}}
   */
  function decideAddressAccess(ctx) {
    const { order, requester, status, distanceM } = ctx;

    if (requester !== order.shipper) {
      return { decision: Decision.DENY, code: Reason.NOT_ASSIGNED, visibleFields: [] };
    }
    if (status !== config.DELIVERING_STATUS) {
      return { decision: Decision.DENY, code: Reason.WRONG_STATUS, visibleFields: [] };
    }
    if (distanceM === null || !Number.isFinite(distanceM) || distanceM < 0) {
      return { decision: Decision.DENY, code: Reason.INVALID_LOCATION, visibleFields: [] };
    }
    if (distanceM > config.ACCESS_RADIUS_M) {
      return { decision: Decision.PARTIAL, code: Reason.TOO_FAR, visibleFields: ["id", "ward"] };
    }
    return {
      decision: Decision.ALLOW,
      code: Reason.OK,
      visibleFields: ["id", "name", "proxyPhone", "address"]
    };
  }

  /**
   * Hệ thống TRƯỚC khi bảo vệ: không kiểm tra gì, biết mã đơn là xem được tất cả.
   * Giữ dạng hàm để so sánh song song với bản đã bảo vệ.
   */
  function decideLegacyAccess() {
    return {
      decision: Decision.ALLOW,
      code: Reason.NO_CHECK,
      visibleFields: ["id", "name", "phone", "address", "shipper"]
    };
  }

  const api = {
    Decision, Reason, parseDistance,
    nextDenialCount, isRateLimited,
    decideAddressAccess, decideLegacyAccess
  };
  core.accessPolicy = api;
  if (typeof module !== "undefined" && module.exports) module.exports = api;
})(typeof globalThis !== "undefined" ? globalThis : window);
