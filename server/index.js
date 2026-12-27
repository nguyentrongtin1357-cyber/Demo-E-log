/**
 * @file server/index.js
 * Máy chủ HTTP & REST API cho demo E-Logistics:
 *  - Toàn bộ kiểm tra ABAC, xác thực (TOTP RFC 6238 + WebAuthn challenge),
 *    chuỗi băm COD + checkpoint độc lập, và ký/kiểm tra HMAC đều chạy ở server.
 *  - Khóa HMAC chỉ nằm trên server (env hoặc data/.hmac-key đã gitignore).
 *  - Trạng thái lưu bền vững trong SQLite (node:sqlite).
 */
"use strict";

const http = require("node:http");
const https = require("node:https");
const fs = require("node:fs");
const path = require("node:path");
const crypto = require("node:crypto");

const { loadServerConfig } = require("./env");
const { createDatabase } = require("./db");
const totp = require("./totp");
const webauthn = require("./webauthn");

// Tái sử dụng trực tiếp các module thuần trong js/core/ và js/data/
const config = require("../js/config");
const { ORDERS, otherOrderId } = require("../js/data/orders");
const accessPolicy = require("../js/core/accessPolicy");
const authPolicy = require("../js/core/authPolicy");
const hashChain = require("../js/core/hashChain");
const { CodLedger, Status: CodStatus } = require("../js/core/codLedger");
const signedLink = require("../js/core/signedLink");

const MIME_TYPES = {
  ".html": "text/html; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".js": "application/javascript; charset=utf-8",
  ".json": "application/json; charset=utf-8",
  ".svg": "image/svg+xml",
  ".png": "image/png",
  ".ico": "image/x-icon"
};

const BLOCKED_PREFIXES = ["/server", "/data", "/.git", "/tests", "/.env", "/package.json"];
const SESSION_COOKIE = "elog_sid";
const MAX_BODY_BYTES = 64 * 1024;
const nowSec = () => Math.floor(Date.now() / 1000);
const timeLabel = () => new Date().toLocaleTimeString("vi-VN");

function parseCookies(header) {
  const out = {};
  if (!header) return out;
  for (const part of header.split(";")) {
    const idx = part.indexOf("=");
    if (idx === -1) continue;
    out[part.slice(0, idx).trim()] = decodeURIComponent(part.slice(idx + 1).trim());
  }
  return out;
}

function sendJson(res, statusCode, payload, extraHeaders = {}) {
  const body = JSON.stringify(payload);
  res.writeHead(statusCode, {
    "Content-Type": "application/json; charset=utf-8",
    "Content-Length": Buffer.byteLength(body),
    "Cache-Control": "no-store",
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    ...extraHeaders
  });
  res.end(body);
}

function readJsonBody(req) {
  return new Promise((resolve, reject) => {
    let size = 0;
    const chunks = [];
    req.on("data", (chunk) => {
      size += chunk.length;
      if (size > MAX_BODY_BYTES) {
        reject(new Error("BODY_TOO_LARGE"));
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on("end", () => {
      if (chunks.length === 0) return resolve({});
      try {
        resolve(JSON.parse(Buffer.concat(chunks).toString("utf8")));
      } catch {
        reject(new Error("INVALID_JSON"));
      }
    });
    req.on("error", reject);
  });
}

function setSessionCookie(sid, secure = false) {
  return `${SESSION_COOKIE}=${encodeURIComponent(sid)}; HttpOnly; SameSite=Lax; Path=/${secure ? "; Secure" : ""}`;
}

function clearSessionCookie(secure = false) {
  return `${SESSION_COOKIE}=; HttpOnly; SameSite=Lax; Path=/; Max-Age=0${secure ? "; Secure" : ""}`;
}

function createAppServer(overrides = {}) {
  const serverCfg = loadServerConfig(overrides);
  const store = createDatabase(serverCfg.dbPath);
  const { db, getKv, setKv, DEMO_ACCOUNT } = store;
  const useTls = Boolean(
    serverCfg.tlsCertPath && serverCfg.tlsKeyPath &&
    fs.existsSync(serverCfg.tlsCertPath) && fs.existsSync(serverCfg.tlsKeyPath)
  );

  // ---------------------- Helpers: Tab 1 ----------------------
  function getAccessState() {
    const logs = db.prepare(
      "SELECT time_label AS time, requester, order_id AS orderId, decision, code, is_legacy AS legacy FROM access_logs ORDER BY id DESC LIMIT 8"
    ).all().map((row) => ({ ...row, legacy: Boolean(row.legacy) }));
    const consecutiveDenials = Number(getKv("t1_consecutive_denials", "0"));
    return {
      logs,
      consecutiveDenials,
      maxDeniedAttempts: config.MAX_DENIED_ATTEMPTS,
      rateLimited: accessPolicy.isRateLimited(consecutiveDenials)
    };
  }

  // ---------------------- Helpers: Tab 2 ----------------------
  function getSessionByReq(req) {
    const cookies = parseCookies(req.headers.cookie);
    const sid = cookies[SESSION_COOKIE];
    if (!sid) return { sid: null, session: { ...authPolicy.NO_SESSION } };
    const row = db.prepare("SELECT sid, method, domain, is_new_device FROM sessions WHERE sid = ?").get(sid);
    if (!row) return { sid: null, session: { ...authPolicy.NO_SESSION } };
    return {
      sid: row.sid,
      session: {
        loggedIn: true,
        method: row.method,
        domain: row.domain,
        isNewDevice: Boolean(row.is_new_device)
      }
    };
  }

  function hasPendingPayout(sid) {
    if (!sid) return false;
    const row = db.prepare("SELECT id FROM payout_requests WHERE sid = ? AND status = 'pending' LIMIT 1").get(sid);
    return Boolean(row);
  }

  // ---------------------- Helpers: Tab 3 ----------------------
  async function ensureCodInitialized() {
    const count = db.prepare("SELECT COUNT(*) AS n FROM cod_blocks").get().n;
    if (count > 0) return;
    await resetCodLedger();
  }

  async function resetCodLedger() {
    const fresh = await CodLedger.create({ initialCod: config.INITIAL_COD, timeLabel: timeLabel() });
    db.exec("DELETE FROM cod_blocks; DELETE FROM cod_checkpoints;");
    const ins = db.prepare("INSERT INTO cod_blocks (step, content, prev_hash, hash) VALUES (?, ?, ?, ?)");
    for (const block of fresh.chain) {
      ins.run(block.step, block.content, block.prev, block.hash);
    }
    db.prepare("INSERT INTO cod_checkpoints (id, checkpoint_hash, updated_at) VALUES (1, ?, ?)").run(
      fresh.checkpoint,
      nowSec()
    );
    setKv("cod_current", fresh.currentCod);
    setKv("cod_pending", "");
    setKv("cod_proposer", "");
  }

  function loadCodSnapshot() {
    const blocks = db.prepare("SELECT step, content, prev_hash AS prev, hash FROM cod_blocks ORDER BY seq ASC").all();
    const cpRow = db.prepare("SELECT checkpoint_hash FROM cod_checkpoints WHERE id = 1").get();
    const pendingRaw = getKv("cod_pending", "");
    return {
      currentCod: Number(getKv("cod_current", String(config.INITIAL_COD))),
      pending: pendingRaw === "" ? null : Number(pendingRaw),
      proposer: getKv("cod_proposer", "") || null,
      checkpoint: cpRow ? cpRow.checkpoint_hash : "",
      chain: blocks
    };
  }

  function persistCodState(ledger) {
    db.exec("DELETE FROM cod_blocks;");
    const ins = db.prepare("INSERT INTO cod_blocks (step, content, prev_hash, hash) VALUES (?, ?, ?, ?)");
    for (const block of ledger.chain) {
      ins.run(block.step, block.content, block.prev, block.hash);
    }
    db.prepare("UPDATE cod_checkpoints SET checkpoint_hash = ?, updated_at = ? WHERE id = 1").run(
      ledger.checkpoint,
      nowSec()
    );
    setKv("cod_current", ledger.currentCod);
    setKv("cod_pending", ledger.pending === null ? "" : ledger.pending);
    setKv("cod_proposer", ledger.proposer || "");
  }

  function hydrateLedger(snap) {
    const ledger = new CodLedger({
      currentCod: snap.currentCod,
      chain: snap.chain.map((b) => ({ ...b })),
      checkpoint: snap.checkpoint
    });
    ledger._pending = snap.pending;
    ledger._proposer = snap.proposer;
    return ledger;
  }

  // ---------------------- Helpers: Tab 4 ----------------------
  async function issueAndSaveLink(orderId) {
    const order = ORDERS[orderId];
    if (!order) return null;
    const exp = nowSec() + config.LINK_TTL_SECONDS;
    const { sig, kid } = serverCfg.kms.sign(`${order.uuid}|${exp}`);
    const link = { uuid: order.uuid, exp, sig, kid };
    db.prepare(`
      INSERT INTO tracking_links (order_id, uuid, exp, sig, issued_at) VALUES (?, ?, ?, ?, ?)
      ON CONFLICT(order_id) DO UPDATE SET uuid = excluded.uuid, exp = excluded.exp, sig = excluded.sig, issued_at = excluded.issued_at
    `).run(orderId, link.uuid, link.exp, link.sig, nowSec());
    return link;
  }

  function getRevokedSigsSet() {
    const rows = db.prepare("SELECT sig FROM revoked_links").all();
    return new Set(rows.map((r) => r.sig));
  }

  // ---------------------- Static file serving ----------------------
  function serveStatic(res, urlPath) {
    const cleanPath = urlPath === "/" ? "/index.html" : urlPath;
    if (BLOCKED_PREFIXES.some((p) => cleanPath === p || cleanPath.startsWith(p + "/"))) {
      sendJson(res, 403, { error: "FORBIDDEN" });
      return;
    }
    const target = path.resolve(serverCfg.rootDir, "." + cleanPath);
    if (!target.startsWith(serverCfg.rootDir)) {
      sendJson(res, 403, { error: "FORBIDDEN" });
      return;
    }
    if (!fs.existsSync(target) || fs.statSync(target).isDirectory()) {
      sendJson(res, 404, { error: "NOT_FOUND" });
      return;
    }
    const ext = path.extname(target).toLowerCase();
    const contentType = MIME_TYPES[ext] || "application/octet-stream";
    const data = fs.readFileSync(target);
    res.writeHead(200, {
      "Content-Type": contentType,
      "Content-Length": data.length,
      "X-Content-Type-Options": "nosniff",
      "X-Frame-Options": "DENY",
      "Referrer-Policy": "no-referrer"
    });
    res.end(data);
  }

  // ---------------------- Request router ----------------------
  const requestHandler = async (req, res) => {
    try {
      const url = new URL(req.url, `http://${req.headers.host || "localhost"}`);
      const pathname = url.pathname;
      const method = req.method || "GET";

      if (!pathname.startsWith("/api/")) {
        if (method !== "GET" && method !== "HEAD") {
          sendJson(res, 405, { error: "METHOD_NOT_ALLOWED" });
          return;
        }
        serveStatic(res, pathname);
        return;
      }

      // Health check (chỉ trả trạng thái cần thiết, không lộ chi tiết hạ tầng/khóa)
      if (pathname === "/api/health" && method === "GET") {
        sendJson(res, 200, {
          ok: true,
          totpPreviewEnabled: serverCfg.allowTotpPreview
        });
        return;
      }

      // ---------- TAB 1: ACCESS POLICY ----------
      if (pathname === "/api/access/logs" && method === "GET") {
        sendJson(res, 200, getAccessState());
        return;
      }

      if (pathname === "/api/access/check" && method === "POST") {
        const body = await readJsonBody(req);
        const order = ORDERS[body.orderId];
        if (!order) return sendJson(res, 400, { error: "INVALID_ORDER" });

        const ctx = {
          order,
          requester: String(body.requester || ""),
          status: String(body.status || ""),
          distanceM: accessPolicy.parseDistance(body.distanceRaw)
        };
        const isLegacy = body.mode === "before";

        if (isLegacy) {
          const verdict = accessPolicy.decideLegacyAccess(ctx);
          db.prepare(
            "INSERT INTO access_logs (time_label, requester, order_id, decision, code, is_legacy, created_at) VALUES (?, ?, ?, ?, ?, 1, ?)"
          ).run(timeLabel(), ctx.requester, order.id, verdict.decision, verdict.code, nowSec());
          const fields = {};
          for (const f of verdict.visibleFields) fields[f] = order[f];
          sendJson(res, 200, { verdict, orderView: fields, ...getAccessState() });
          return;
        }

        const currentDenials = Number(getKv("t1_consecutive_denials", "0"));
        if (accessPolicy.isRateLimited(currentDenials)) {
          const verdict = { decision: accessPolicy.Decision.DENY, code: accessPolicy.Reason.RATE_LIMITED, visibleFields: [] };
          db.prepare(
            "INSERT INTO access_logs (time_label, requester, order_id, decision, code, is_legacy, created_at) VALUES (?, ?, ?, ?, ?, 0, ?)"
          ).run(timeLabel(), ctx.requester, order.id, verdict.decision, verdict.code, nowSec());
          sendJson(res, 429, { verdict, orderView: {}, ...getAccessState() });
          return;
        }

        const verdict = accessPolicy.decideAddressAccess(ctx);
        const nextDenials = accessPolicy.nextDenialCount(currentDenials, verdict.decision);
        setKv("t1_consecutive_denials", nextDenials);
        db.prepare(
          "INSERT INTO access_logs (time_label, requester, order_id, decision, code, is_legacy, created_at) VALUES (?, ?, ?, ?, ?, 0, ?)"
        ).run(timeLabel(), ctx.requester, order.id, verdict.decision, verdict.code, nowSec());

        const orderView = { id: order.id, shipper: order.shipper, ward: order.ward };
        for (const f of verdict.visibleFields) orderView[f] = order[f];
        sendJson(res, 200, { verdict, orderView, distanceM: ctx.distanceM, ...getAccessState() });
        return;
      }

      if (pathname === "/api/access/reset" && method === "POST") {
        db.exec("DELETE FROM access_logs;");
        setKv("t1_consecutive_denials", "0");
        sendJson(res, 200, getAccessState());
        return;
      }

      // ---------- TAB 2: AUTH POLICY + TOTP + WEBAUTHN ----------
      if (pathname === "/api/auth/state" && method === "GET") {
        const { sid, session } = getSessionByReq(req);
        sendJson(res, 200, { session, payoutPending: hasPendingPayout(sid) });
        return;
      }

      if (pathname === "/api/auth/totp-info" && method === "GET") {
        const ts = nowSec();
        if (!serverCfg.allowTotpPreview) {
          sendJson(res, 200, {
            account: DEMO_ACCOUNT,
            period: 30,
            remainingSeconds: 30 - (ts % 30),
            previewEnabled: false
          });
          return;
        }
        const row = db.prepare("SELECT secret_base32 FROM totp_accounts WHERE account = ?").get(DEMO_ACCOUNT);
        const secret = row.secret_base32;
        sendJson(res, 200, {
          account: DEMO_ACCOUNT,
          secretBase32: secret,
          otpauthUri: totp.buildOtpAuthUri({ account: DEMO_ACCOUNT, secret }),
          period: 30,
          remainingSeconds: 30 - (ts % 30),
          previewEnabled: true,
          currentCode: totp.generateTotp(secret, ts)
        });
        return;
      }

      if (pathname === "/api/auth/webauthn/register" && method === "POST") {
        const body = await readJsonBody(req);
        const credentialId = String(body.credentialId || "").trim();
        const publicKeyPem = String(body.publicKeyPem || "").trim();
        if (!credentialId || !publicKeyPem.includes("BEGIN PUBLIC KEY")) {
          return sendJson(res, 400, { error: "INVALID_CREDENTIAL" });
        }
        db.prepare(`
          INSERT INTO webauthn_credentials (credential_id, account, public_key_pem, sign_count, created_at)
          VALUES (?, ?, ?, 0, ?)
          ON CONFLICT(credential_id) DO UPDATE SET public_key_pem = excluded.public_key_pem, sign_count = 0
        `).run(credentialId, DEMO_ACCOUNT, publicKeyPem, nowSec());
        sendJson(res, 200, { registered: true, credentialId, account: DEMO_ACCOUNT });
        return;
      }

      if (pathname === "/api/auth/webauthn/options" && method === "POST") {
        const challenge = crypto.randomBytes(32).toString("base64url");
        db.prepare("INSERT INTO webauthn_challenges (challenge, rp_id, purpose, expires_at) VALUES (?, ?, 'get', ?)").run(
          challenge,
          serverCfg.rpId,
          nowSec() + 60
        );
        const creds = db.prepare("SELECT credential_id AS id FROM webauthn_credentials WHERE account = ?").all(DEMO_ACCOUNT);
        sendJson(res, 200, {
          challenge,
          rpId: serverCfg.rpId,
          timeout: 60000,
          userVerification: "preferred",
          allowCredentials: creds.map((c) => ({ type: "public-key", id: c.id }))
        });
        return;
      }

      if (pathname === "/api/auth/webauthn/verify" && method === "POST") {
        const body = await readJsonBody(req);
        const challenge = String(body.challenge || "");
        const credentialId = String(body.credentialId || "");
        const chRow = db.prepare("SELECT challenge, rp_id, expires_at FROM webauthn_challenges WHERE challenge = ?").get(challenge);
        if (!chRow) return sendJson(res, 401, { valid: false, code: "CHALLENGE_NOT_FOUND" });
        // Xóa challenge ngay lập tức để chống tấn công phát lại (replay attack)
        db.prepare("DELETE FROM webauthn_challenges WHERE challenge = ?").run(challenge);
        if (nowSec() > chRow.expires_at) {
          return sendJson(res, 401, { valid: false, code: "CHALLENGE_EXPIRED" });
        }

        const credRow = db.prepare(
          "SELECT credential_id, public_key_pem, sign_count FROM webauthn_credentials WHERE credential_id = ?"
        ).get(credentialId);
        if (!credRow) return sendJson(res, 401, { valid: false, code: "CREDENTIAL_NOT_FOUND" });

        const check = webauthn.verifyAssertion({
          expectedChallenge: chRow.challenge,
          expectedRpId: chRow.rp_id,
          allowedOrigins: serverCfg.allowedOrigins,
          publicKeyPem: credRow.public_key_pem,
          previousSignCount: credRow.sign_count,
          clientDataJSONB64: body.clientDataJSON,
          authenticatorDataB64: body.authenticatorData,
          signatureB64: body.signature
        });

        if (!check.valid) {
          return sendJson(res, 401, check);
        }

        db.prepare("UPDATE webauthn_credentials SET sign_count = ? WHERE credential_id = ?").run(
          check.newSignCount,
          credRow.credential_id
        );
        const newSid = crypto.randomBytes(24).toString("hex");
        db.prepare(
          "INSERT INTO sessions (sid, method, domain, is_new_device, mode, created_at) VALUES (?, ?, ?, 0, 'after', ?)"
        ).run(newSid, authPolicy.Method.PASSKEY, config.TRUSTED_DOMAIN, nowSec());
        sendJson(
          res,
          200,
          {
            valid: true,
            code: "PASSKEY_OK",
            signCount: check.newSignCount,
            session: { loggedIn: true, method: authPolicy.Method.PASSKEY, domain: config.TRUSTED_DOMAIN, isNewDevice: false }
          },
          { "Set-Cookie": setSessionCookie(newSid, useTls) }
        );
        return;
      }

      if (pathname === "/api/auth/login" && method === "POST") {
        const body = await readJsonBody(req);
        const input = {
          domain: String(body.domain || config.TRUSTED_DOMAIN),
          method: String(body.method || authPolicy.Method.PASSWORD_OTP),
          isNewDevice: Boolean(body.isNewDevice)
        };
        const isProtected = body.mode === "after";

        // Xác minh mã TOTP RFC 6238 thật kèm giới hạn chống brute-force (khóa sau 5 lần sai)
        if (isProtected && input.method === authPolicy.Method.PASSWORD_OTP && body.totpCode !== undefined && String(body.totpCode).trim() !== "") {
          const failed = Number(getKv("totp_failed_attempts", "0"));
          if (failed >= 5) {
            sendJson(res, 429, {
              decision: "deny",
              code: "TOTP_LOCKED",
              session: { ...authPolicy.NO_SESSION },
              payoutPending: false
            });
            return;
          }
          const row = db.prepare("SELECT secret_base32 FROM totp_accounts WHERE account = ?").get(DEMO_ACCOUNT);
          const validCode = totp.verifyTotp(row.secret_base32, body.totpCode);
          if (!validCode) {
            setKv("totp_failed_attempts", failed + 1);
            sendJson(res, 401, {
              decision: "deny",
              code: "TOTP_INVALID",
              attemptsRemaining: Math.max(0, 4 - failed),
              session: { ...authPolicy.NO_SESSION },
              payoutPending: false
            });
            return;
          }
          setKv("totp_failed_attempts", "0");
        }

        const verdict = isProtected ? authPolicy.protectedLogin(input) : authPolicy.legacyLogin(input);
        const { sid: oldSid } = getSessionByReq(req);
        if (oldSid) {
          db.prepare("DELETE FROM sessions WHERE sid = ?").run(oldSid);
          db.prepare("DELETE FROM payout_requests WHERE sid = ?").run(oldSid);
        }

        if (verdict.session.loggedIn) {
          const newSid = crypto.randomBytes(24).toString("hex");
          db.prepare(
            "INSERT INTO sessions (sid, method, domain, is_new_device, mode, created_at) VALUES (?, ?, ?, ?, ?, ?)"
          ).run(newSid, verdict.session.method, verdict.session.domain, verdict.session.isNewDevice ? 1 : 0, isProtected ? "after" : "before", nowSec());
          sendJson(res, 200, { ...verdict, payoutPending: false }, { "Set-Cookie": setSessionCookie(newSid, useTls) });
          return;
        }

        sendJson(res, 200, { ...verdict, payoutPending: false }, { "Set-Cookie": clearSessionCookie(useTls) });
        return;
      }

      if (pathname === "/api/auth/payout" && method === "POST") {
        const body = await readJsonBody(req);
        const isProtected = body.mode === "after";
        const { sid, session } = getSessionByReq(req);
        const verdict = authPolicy.decidePayoutChange(session, isProtected);

        if (verdict.code === authPolicy.Payout.QUEUED_FOR_REVIEW && sid) {
          db.prepare("DELETE FROM payout_requests WHERE sid = ?").run(sid);
          db.prepare("INSERT INTO payout_requests (sid, status, hold_hours, created_at) VALUES (?, 'pending', ?, ?)").run(
            sid,
            verdict.holdHours,
            nowSec()
          );
        }

        sendJson(res, 200, {
          ...verdict,
          session,
          payoutPending: hasPendingPayout(sid)
        });
        return;
      }

      if (pathname === "/api/auth/payout/revoke" && method === "POST") {
        db.exec("DELETE FROM payout_requests; DELETE FROM sessions;");
        const verdict = authPolicy.revokeAndCancelPayout();
        sendJson(res, 200, { ...verdict, payoutPending: false }, { "Set-Cookie": clearSessionCookie() });
        return;
      }

      if (pathname === "/api/auth/reset" && method === "POST") {
        const { sid } = getSessionByReq(req);
        if (sid) {
          db.prepare("DELETE FROM payout_requests WHERE sid = ?").run(sid);
          db.prepare("DELETE FROM sessions WHERE sid = ?").run(sid);
        }
        setKv("totp_failed_attempts", "0");
        sendJson(res, 200, { session: { ...authPolicy.NO_SESSION }, payoutPending: false }, { "Set-Cookie": clearSessionCookie(useTls) });
        return;
      }

      // ---------- TAB 3: COD LEDGER + HASH CHAIN + SQLITE CHECKPOINT ----------
      if (pathname === "/api/cod/state" && method === "GET") {
        await ensureCodInitialized();
        const snap = loadCodSnapshot();
        const integrity = await hashChain.verifyChain(snap.chain, snap.checkpoint);
        sendJson(res, 200, { ...snap, integrity });
        return;
      }

      if (pathname === "/api/cod/propose" && method === "POST") {
        await ensureCodInitialized();
        const body = await readJsonBody(req);
        const amount = CodLedger.parseAmount(body.amountRaw);
        const snap = loadCodSnapshot();
        const ledger = hydrateLedger(snap);

        if (amount === null) return sendJson(res, 400, { status: "INVALID_AMOUNT", ...snap });
        if (amount === ledger.currentCod) return sendJson(res, 400, { status: "UNCHANGED", amount, ...snap });

        if (body.mode === "before") {
          const change = ledger.directEdit(amount, timeLabel());
          db.prepare("INSERT INTO cod_blocks (step, content, prev_hash, hash) VALUES (?, ?, ?, ?)").run(
            ledger.chain[ledger.chain.length - 1].step,
            ledger.chain[ledger.chain.length - 1].content,
            ledger.chain[ledger.chain.length - 1].prev,
            ledger.chain[ledger.chain.length - 1].hash
          );
          setKv("cod_current", ledger.currentCod);
          const updated = loadCodSnapshot();
          sendJson(res, 200, { status: "DIRECT_EDIT", ...change, ...updated });
          return;
        }

        const proposer = String(body.proposer || "Lan");
        const outcome = await ledger.propose(amount, timeLabel(), proposer);
        if (outcome.status === CodStatus.PROPOSED) {
          persistCodState(ledger);
        }
        const updated = loadCodSnapshot();
        const integrity = await ledger.verify();
        sendJson(res, 200, { outcome, ...updated, integrity });
        return;
      }

      if (pathname === "/api/cod/approve" && method === "POST") {
        await ensureCodInitialized();
        const body = await readJsonBody(req);
        const approver = String(body.approver || "Minh");
        const snap = loadCodSnapshot();
        const ledger = hydrateLedger(snap);
        const outcome = await ledger.approve(timeLabel(), approver);
        if (outcome.status === CodStatus.APPROVED) {
          persistCodState(ledger);
        }
        const updated = loadCodSnapshot();
        const integrity = await ledger.verify();
        sendJson(res, 200, { outcome, ...updated, integrity });
        return;
      }

      if (pathname === "/api/cod/tamper" && method === "POST") {
        await ensureCodInitialized();
        const body = await readJsonBody(req);
        const parsed = CodLedger.parseAmount(body.amountRaw);
        const snap = loadCodSnapshot();
        if (parsed === null) {
          return sendJson(res, 400, { status: "INVALID_AMOUNT", ...snap });
        }
        const { formatVnd } = require("../js/core/format");
        const tamperedContent = `COD ban đầu: ${formatVnd(parsed)} (BỊ SỬA LÉN)`;
        const first = db.prepare("SELECT seq FROM cod_blocks ORDER BY seq ASC LIMIT 1").get();
        if (first) {
          db.prepare("UPDATE cod_blocks SET content = ? WHERE seq = ?").run(
            tamperedContent,
            first.seq
          );
        }
        const updated = loadCodSnapshot();
        const integrity = await hashChain.verifyChain(updated.chain, updated.checkpoint);
        sendJson(res, 200, { tamperedAmount: parsed, ...updated, integrity });
        return;
      }

      if (pathname === "/api/cod/rehash" && method === "POST") {
        await ensureCodInitialized();
        const snap = loadCodSnapshot();
        const ledger = hydrateLedger(snap);
        const outcome = await ledger.rehash();
        // Chỉ cập nhật bảng cod_blocks (mô phỏng kẻ gian tính lại chuỗi); KHÔNG sửa cod_checkpoints!
        db.exec("DELETE FROM cod_blocks;");
        const ins = db.prepare("INSERT INTO cod_blocks (step, content, prev_hash, hash) VALUES (?, ?, ?, ?)");
        for (const block of ledger.chain) {
          ins.run(block.step, block.content, block.prev, block.hash);
        }
        const updated = loadCodSnapshot();
        const integrity = await hashChain.verifyChain(updated.chain, updated.checkpoint);
        sendJson(res, 200, { outcome, ...updated, integrity });
        return;
      }

      if (pathname === "/api/cod/verify" && method === "GET") {
        await ensureCodInitialized();
        const snap = loadCodSnapshot();
        const integrity = await hashChain.verifyChain(snap.chain, snap.checkpoint);
        sendJson(res, 200, { ...snap, integrity });
        return;
      }

      if (pathname === "/api/cod/reset" && method === "POST") {
        await resetCodLedger();
        const snap = loadCodSnapshot();
        const integrity = await hashChain.verifyChain(snap.chain, snap.checkpoint);
        sendJson(res, 200, { ...snap, integrity });
        return;
      }

      // ---------- TAB 4: SIGNED LINKS (SERVER-SIDE HMAC + SQLITE REVOCATION) ----------
      if (pathname === "/api/links/current" && method === "GET") {
        const orderId = url.searchParams.get("orderId") || "10231";
        if (!ORDERS[orderId]) return sendJson(res, 400, { error: "INVALID_ORDER" });
        let row = db.prepare("SELECT uuid, exp, sig FROM tracking_links WHERE order_id = ?").get(orderId);
        if (!row) row = await issueAndSaveLink(orderId);
        const revoked = getRevokedSigsSet().has(row.sig);
        sendJson(res, 200, { orderId, link: row, revoked });
        return;
      }

      if (pathname === "/api/links/issue" && method === "POST") {
        const body = await readJsonBody(req);
        const orderId = String(body.orderId || "10231");
        const link = await issueAndSaveLink(orderId);
        if (!link) return sendJson(res, 400, { error: "INVALID_ORDER" });
        sendJson(res, 200, { orderId, link, revoked: false });
        return;
      }

      if (pathname === "/api/links/revoke" && method === "POST") {
        const body = await readJsonBody(req);
        const sig = String(body.sig || "");
        if (!sig) return sendJson(res, 400, { error: "MISSING_SIG" });
        db.prepare("INSERT OR IGNORE INTO revoked_links (sig, revoked_at) VALUES (?, ?)").run(sig, nowSec());
        sendJson(res, 200, { revoked: true, sig });
        return;
      }

      if (pathname === "/api/links/verify" && method === "POST") {
        const body = await readJsonBody(req);
        const orderId = String(body.orderId || "10231");
        const targetId = body.tampered ? otherOrderId(orderId) : orderId;
        const order = ORDERS[targetId];
        if (!order) return sendJson(res, 400, { error: "INVALID_ORDER" });

        if (body.mode === "before") {
          sendJson(res, 200, {
            legacy: true,
            order: {
              id: order.id,
              name: order.name,
              phone: order.phone,
              address: order.address,
              statusText: order.statusText
            }
          });
          return;
        }

        const presented = {
          uuid: String(body.presentedUuid || order.uuid),
          exp: Number(body.exp),
          sig: String(body.sig || "")
        };
        const effectiveNow = Math.max(nowSec(), Number(body.simulatedNow || 0));
        const kmsCheck = serverCfg.kms.verify(`${presented.uuid}|${presented.exp}`, presented.sig);
        let verdict;
        if (!kmsCheck.valid) {
          verdict = { valid: false, code: signedLink.Result.BAD_SIGNATURE };
        } else if (getRevokedSigsSet().has(presented.sig)) {
          verdict = { valid: false, code: signedLink.Result.REVOKED };
        } else if (effectiveNow > presented.exp) {
          verdict = { valid: false, code: signedLink.Result.EXPIRED };
        } else {
          verdict = { valid: true, code: signedLink.Result.OK, kid: kmsCheck.kid };
        }
        sendJson(res, 200, {
          legacy: false,
          verdict,
          order: verdict.valid ? { id: order.id, statusText: order.statusText } : null
        });
        return;
      }

      sendJson(res, 404, { error: "API_NOT_FOUND" });
    } catch (err) {
      if (err && err.message === "INVALID_JSON") {
        sendJson(res, 400, { error: "INVALID_JSON" });
        return;
      }
      if (err && err.message === "BODY_TOO_LARGE") {
        sendJson(res, 413, { error: "BODY_TOO_LARGE" });
        return;
      }
      console.error("[server error]", err);
      sendJson(res, 500, { error: "INTERNAL_SERVER_ERROR" });
    }
  };

  const server = useTls
    ? https.createServer(
      {
        cert: fs.readFileSync(serverCfg.tlsCertPath),
        key: fs.readFileSync(serverCfg.tlsKeyPath)
      },
      requestHandler
    )
    : http.createServer(requestHandler);

  function codLedgerTamperedText() {
    return require("../js/core/codLedger").TAMPERED_FIRST_CONTENT;
  }

  return { server, store, config: serverCfg, useTls };
}

if (require.main === module) {
  const { server, config: serverCfg, useTls } = createAppServer();
  const proto = useTls ? "https" : "http";
  server.listen(serverCfg.port, () => {
    const keyMeta = serverCfg.kms.getActiveKeyMeta();
    console.log(`E-Logistics Demo Server chạy tại ${proto}://localhost:${serverCfg.port}`);
    console.log(`SQLite DB: ${serverCfg.dbPath}`);
    console.log(`KMS Provider: ${keyMeta.source} (active kid: ${keyMeta.kid}, rotated: ${keyMeta.rotatedKeysCount})`);
    console.log(`TOTP preview API: ${serverCfg.allowTotpPreview ? "BẬT (demo)" : "TẮT (production)"}`);
  });
}

module.exports = { createAppServer };
