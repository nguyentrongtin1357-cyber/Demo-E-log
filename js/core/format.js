/**
 * @file format.js
 * Định dạng hiển thị thuần (không đụng DOM).
 */
(function (root) {
  "use strict";

  const ELog = (root.ELog = root.ELog || {});
  const core = (ELog.core = ELog.core || {});

  /** 500000 -> "500.000 đ" */
  function formatVnd(amount) {
    return amount.toLocaleString("vi-VN") + " đ";
  }

  /** Rút gọn hash để hiển thị: 16 ký tự đầu + "...". */
  function shortHash(hash, length) {
    const n = length || (ELog.config ? ELog.config.HASH_PREVIEW_LENGTH : 16);
    return hash.slice(0, n) + "...";
  }

  const api = { formatVnd, shortHash };
  core.format = api;
  if (typeof module !== "undefined" && module.exports) module.exports = api;
})(typeof globalThis !== "undefined" ? globalThis : window);
