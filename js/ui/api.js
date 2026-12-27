/**
 * @file api.js
 * Tầng gọi REST API phía server (credentials: same-origin để gửi HttpOnly cookie phiên).
 */
(function (root) {
  "use strict";

  const ELog = (root.ELog = root.ELog || {});
  const ui = (ELog.ui = ELog.ui || {});

  async function request(method, path, body) {
    const opts = {
      method,
      credentials: "same-origin",
      headers: {}
    };
    if (body !== undefined) {
      opts.headers["Content-Type"] = "application/json";
      opts.body = JSON.stringify(body);
    }
    const res = await fetch(path, opts);
    const data = await res.json().catch(() => ({}));
    return { ok: res.ok, status: res.status, data };
  }

  ui.api = {
    get: (path) => request("GET", path),
    post: (path, body) => request("POST", path, body || {})
  };
})(typeof globalThis !== "undefined" ? globalThis : window);
