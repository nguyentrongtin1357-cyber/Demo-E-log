/**
 * @file authPolicy.js
 * Kịch bản 2 - Chống mất tài khoản qua trang giả mạo (phishing).
 *
 * Ý tưởng chính:
 *  - Passkey (WebAuthn) gắn khóa với TÊN MIỀN thật, nên trang giả không lấy được
 *    chữ ký hợp lệ.
 *  - TOTP vẫn có thể bị lừa nhập vào trang giả, nên phiên TOTP trên thiết bị mới
 *    bị giới hạn quyền (step-up).
 *  - Thao tác nhạy cảm (đổi tài khoản nhận tiền) bị khóa trên phiên hạn chế và
 *    phải chờ một khoảng thời gian trước khi có hiệu lực.
 */
(function (root) {
  "use strict";

  const ELog = (root.ELog = root.ELog || {});
  const core = (ELog.core = ELog.core || {});
  const config = ELog.config || require("../config");

  const Method = Object.freeze({ PASSWORD_OTP: "password_otp", PASSKEY: "passkey" });
  const Decision = Object.freeze({ ALLOW: "allow", INFO: "info", DENY: "deny" });

  const Login = Object.freeze({
    // Trước khi bảo vệ
    LEGACY_PHISHED: "LEGACY_PHISHED",
    LEGACY_OK: "LEGACY_OK",
    // Sau khi bảo vệ
    PASSKEY_ORIGIN_MISMATCH: "PASSKEY_ORIGIN_MISMATCH",
    CREDENTIALS_PHISHED_RESTRICTED: "CREDENTIALS_PHISHED_RESTRICTED",
    PASSKEY_OK: "PASSKEY_OK",
    TOTP_NEW_DEVICE_RESTRICTED: "TOTP_NEW_DEVICE_RESTRICTED",
    TOTP_TRUSTED_OK: "TOTP_TRUSTED_OK"
  });

  const Payout = Object.freeze({
    NOT_LOGGED_IN: "NOT_LOGGED_IN",
    IMMEDIATE_CHANGE: "IMMEDIATE_CHANGE",
    LOCKED_NEW_DEVICE: "LOCKED_NEW_DEVICE",
    QUEUED_FOR_REVIEW: "QUEUED_FOR_REVIEW",
    CANCELLED_BY_OWNER: "CANCELLED_BY_OWNER"
  });

  const NO_SESSION = Object.freeze({
    loggedIn: false,
    method: null,
    domain: null,
    isNewDevice: false
  });

  const isPhishingDomain = (domain) => domain !== config.TRUSTED_DOMAIN;

  function session(method, domain, isNewDevice) {
    return { loggedIn: true, method, domain, isNewDevice };
  }

  /**
   * Hệ thống TRƯỚC khi bảo vệ: chỉ có mật khẩu + OTP, không kiểm tra tên miền.
   * @returns {{decision: string, code: string, session: object, passkeyRequested: boolean}}
   */
  function legacyLogin({ domain, method, isNewDevice }) {
    const passkeyRequested = method === Method.PASSKEY;
    const phished = isPhishingDomain(domain);
    return {
      decision: phished ? Decision.DENY : Decision.ALLOW,
      code: phished ? Login.LEGACY_PHISHED : Login.LEGACY_OK,
      session: session(Method.PASSWORD_OTP, domain, isNewDevice),
      passkeyRequested
    };
  }

  /**
   * Hệ thống SAU khi bảo vệ.
   * @returns {{decision: string, code: string, session: object}}
   */
  function protectedLogin({ domain, method, isNewDevice }) {
    if (isPhishingDomain(domain)) {
      if (method === Method.PASSKEY) {
        return { decision: Decision.DENY, code: Login.PASSKEY_ORIGIN_MISMATCH, session: { ...NO_SESSION } };
      }
      // Kẻ gian lấy được mật khẩu + TOTP, nhưng phiên bị coi là thiết bị mới.
      return {
        decision: Decision.DENY,
        code: Login.CREDENTIALS_PHISHED_RESTRICTED,
        session: session(Method.PASSWORD_OTP, domain, true)
      };
    }

    if (method === Method.PASSKEY) {
      return { decision: Decision.ALLOW, code: Login.PASSKEY_OK, session: session(Method.PASSKEY, domain, isNewDevice) };
    }
    if (isNewDevice) {
      return {
        decision: Decision.INFO,
        code: Login.TOTP_NEW_DEVICE_RESTRICTED,
        session: session(Method.PASSWORD_OTP, domain, true)
      };
    }
    return {
      decision: Decision.ALLOW,
      code: Login.TOTP_TRUSTED_OK,
      session: session(Method.PASSWORD_OTP, domain, false)
    };
  }

  /**
   * Quyết định cho thao tác "đổi tài khoản nhận tiền".
   * @param {object} sess  phiên hiện tại
   * @param {boolean} isProtected  true = hệ thống đã bảo vệ
   */
  function decidePayoutChange(sess, isProtected) {
    if (!sess.loggedIn) return { decision: Decision.DENY, code: Payout.NOT_LOGGED_IN };
    if (!isProtected) return { decision: Decision.DENY, code: Payout.IMMEDIATE_CHANGE };
    if (sess.method === Method.PASSWORD_OTP && sess.isNewDevice) {
      return { decision: Decision.DENY, code: Payout.LOCKED_NEW_DEVICE };
    }
    return { decision: Decision.INFO, code: Payout.QUEUED_FOR_REVIEW, holdHours: config.PAYOUT_HOLD_HOURS };
  }

  /** Chủ tài khoản báo "Không phải tôi": hủy yêu cầu đổi tài khoản và thu hồi phiên. */
  function revokeAndCancelPayout() {
    return {
      decision: Decision.ALLOW,
      code: Payout.CANCELLED_BY_OWNER,
      session: { ...NO_SESSION }
    };
  }

  const api = {
    Method, Decision, Login, Payout, NO_SESSION,
    legacyLogin, protectedLogin, decidePayoutChange, revokeAndCancelPayout
  };
  core.authPolicy = api;
  if (typeof module !== "undefined" && module.exports) module.exports = api;
})(typeof globalThis !== "undefined" ? globalThis : window);
