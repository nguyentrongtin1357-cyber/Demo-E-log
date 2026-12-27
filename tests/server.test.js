const test = require("node:test");
const assert = require("node:assert/strict");
const crypto = require("node:crypto");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { createAppServer } = require("../server/index");
const { createKmsProvider } = require("../server/kms");
const webauthn = require("../server/webauthn");
const totp = require("../server/totp");

async function withServer(fn, overrides = {}) {
  const app = createAppServer({
    dbPath: ":memory:",
    hmacSecret: "unit-test-server-secret-32bytes!",
    allowTotpPreview: true,
    ...overrides
  });
  await new Promise((resolve) => app.server.listen(0, "127.0.0.1", resolve));
  const { port } = app.server.address();
  const baseUrl = `http://127.0.0.1:${port}`;
  try {
    await fn({ baseUrl, app });
  } finally {
    await new Promise((resolve) => app.server.close(resolve));
    app.store.close();
  }
}

async function jsonReq(baseUrl, method, path, body, cookie) {
  const headers = {};
  if (body !== undefined) headers["Content-Type"] = "application/json";
  if (cookie) headers.Cookie = cookie;
  const res = await fetch(`${baseUrl}${path}`, {
    method,
    headers,
    body: body !== undefined ? JSON.stringify(body) : undefined
  });
  const data = await res.json();
  return { status: res.status, data, setCookie: res.headers.get("set-cookie") };
}

test("RFC 6238 TOTP: tạo và xác minh mã 6 số", () => {
  const secret = totp.generateTotpSecret();
  const ts = 1_700_000_000;
  const code = totp.generateTotp(secret, ts);
  assert.match(code, /^\d{6}$/);
  assert.equal(totp.verifyTotp(secret, code, ts), true);
  assert.equal(totp.verifyTotp(secret, code, ts + 25), true);
  assert.equal(totp.verifyTotp(secret, "000000" === code ? "111111" : "000000", ts), false);
});

test("Backend chặn truy cập trực tiếp file nhạy cảm và chạy health check", async () => {
  await withServer(async ({ baseUrl }) => {
    const health = await jsonReq(baseUrl, "GET", "/api/health");
    assert.equal(health.status, 200);
    assert.equal(health.data.ok, true);
    assert.equal(health.data.hmacSecret, undefined);
    assert.equal(health.data.kmsSource, undefined);
    assert.equal(health.data.activeKeyId, undefined);

    const blocked = await jsonReq(baseUrl, "GET", "/server/env.js");
    assert.equal(blocked.status, 403);
    const blockedEnv = await jsonReq(baseUrl, "GET", "/.env");
    assert.equal(blockedEnv.status, 403);
  });
});

test("Tab 1 API: ghi log SQLite và tạm khóa HTTP 429 sau 3 lần sai quyền", async () => {
  await withServer(async ({ baseUrl }) => {
    for (let i = 0; i < 3; i++) {
      const r = await jsonReq(baseUrl, "POST", "/api/access/check", {
        mode: "after",
        orderId: "10231",
        requester: "Người lạ",
        status: "Đang giao",
        distanceRaw: "100"
      });
      assert.equal(r.status, 200);
      assert.equal(r.data.verdict.code, "NOT_ASSIGNED");
    }
    const locked = await jsonReq(baseUrl, "POST", "/api/access/check", {
      mode: "after",
      orderId: "10231",
      requester: "Shipper A",
      status: "Đang giao",
      distanceRaw: "100"
    });
    assert.equal(locked.status, 429);
    assert.equal(locked.data.verdict.code, "RATE_LIMITED");
    assert.equal(locked.data.logs.length, 4);
  });
});

test("Tab 2 API: TOTP thật, cookie HttpOnly, giữ payout 24h và thu hồi phiên", async () => {
  await withServer(async ({ baseUrl }) => {
    const info = await jsonReq(baseUrl, "GET", "/api/auth/totp-info");
    assert.equal(info.status, 200);

    const badTotp = await jsonReq(baseUrl, "POST", "/api/auth/login", {
      mode: "after",
      domain: "giaohang.example",
      method: "password_otp",
      isNewDevice: false,
      totpCode: "000000" === info.data.currentCode ? "111111" : "000000"
    });
    assert.equal(badTotp.status, 401);
    assert.equal(badTotp.data.code, "TOTP_INVALID");

    const okLogin = await jsonReq(baseUrl, "POST", "/api/auth/login", {
      mode: "after",
      domain: "giaohang.example",
      method: "password_otp",
      isNewDevice: false,
      totpCode: info.data.currentCode
    });
    assert.equal(okLogin.status, 200);
    assert.ok(okLogin.setCookie && okLogin.setCookie.includes("HttpOnly"));
    const cookie = okLogin.setCookie.split(";")[0];

    const challenge = await jsonReq(baseUrl, "POST", "/api/auth/webauthn/options");
    assert.equal(challenge.status, 200);
    assert.ok(challenge.data.challenge.length >= 32);

    const payout = await jsonReq(baseUrl, "POST", "/api/auth/payout", { mode: "after" }, cookie);
    assert.equal(payout.data.code, "QUEUED_FOR_REVIEW");
    assert.equal(payout.data.payoutPending, true);

    const revoked = await jsonReq(baseUrl, "POST", "/api/auth/payout/revoke", {}, cookie);
    assert.equal(revoked.data.code, "CANCELLED_BY_OWNER");
    assert.equal(revoked.data.session.loggedIn, false);
  });
});

test("Tab 3 API: chặn tự duyệt, phát hiện sửa lén và lệch checkpoint sau rehash", async () => {
  await withServer(async ({ baseUrl }) => {
    const p = await jsonReq(baseUrl, "POST", "/api/cod/propose", {
      mode: "after",
      amountRaw: "350000",
      proposer: "Lan"
    });
    assert.equal(p.data.outcome.status, "PROPOSED");

    const selfApprove = await jsonReq(baseUrl, "POST", "/api/cod/approve", { approver: "Lan" });
    assert.equal(selfApprove.data.outcome.status, "SELF_APPROVAL_DENIED");

    const approved = await jsonReq(baseUrl, "POST", "/api/cod/approve", { approver: "Minh" });
    assert.equal(approved.data.outcome.status, "APPROVED");
    assert.equal(approved.data.currentCod, 350000);

    const badTamper = await jsonReq(baseUrl, "POST", "/api/cod/tamper", { amountRaw: "" });
    assert.equal(badTamper.status, 400);
    assert.equal(badTamper.data.status, "INVALID_AMOUNT");

    const tampered = await jsonReq(baseUrl, "POST", "/api/cod/tamper", { amountRaw: "300000" });
    assert.equal(tampered.data.tamperedAmount, 300000);
    assert.ok(tampered.data.chain[0].content.includes("300.000 đ"));
    const rehashed = await jsonReq(baseUrl, "POST", "/api/cod/rehash");
    assert.equal(rehashed.data.outcome.matchesCheckpoint, false);
    assert.equal(rehashed.data.integrity.valid, false);
    assert.equal(rehashed.data.integrity.code, "CHECKPOINT_MISMATCH");
  });
});

test("Tab 4 API: ký HMAC phía server, chống sửa token và thu hồi bền vững", async () => {
  await withServer(async ({ baseUrl }) => {
    const issued = await jsonReq(baseUrl, "POST", "/api/links/issue", { orderId: "10231" });
    const link = issued.data.link;

    const ok = await jsonReq(baseUrl, "POST", "/api/links/verify", {
      mode: "after",
      orderId: "10231",
      tampered: false,
      presentedUuid: link.uuid,
      exp: link.exp,
      sig: link.sig
    });
    assert.equal(ok.data.verdict.code, "OK");
    assert.equal(ok.data.order.statusText, "Đang giao hàng");

    const bad = await jsonReq(baseUrl, "POST", "/api/links/verify", {
      mode: "after",
      orderId: "10231",
      tampered: true,
      exp: link.exp,
      sig: link.sig
    });
    assert.equal(bad.data.verdict.code, "BAD_SIGNATURE");

    await jsonReq(baseUrl, "POST", "/api/links/revoke", { sig: link.sig });
    const revoked = await jsonReq(baseUrl, "POST", "/api/links/verify", {
      mode: "after",
      orderId: "10231",
      tampered: false,
      presentedUuid: link.uuid,
      exp: link.exp,
      sig: link.sig
    });
    assert.equal(revoked.data.verdict.code, "REVOKED");
  });
});

test("KMS provider: local-envelope AES-256-GCM và xoay vòng khóa", () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "elog-kms-"));
  try {
    const k1 = createKmsProvider({ dataDir: tmpDir });
    const k2 = createKmsProvider({ dataDir: tmpDir });
    assert.equal(k1.getActiveKeyMeta().kid, k2.getActiveKeyMeta().kid);
    assert.ok(fs.existsSync(path.join(tmpDir, "hmac-key.envelope.json")));

    const oldKms = createKmsProvider({ mode: "env", envSecret: "old-secret-key-123456" });
    const signedOld = oldKms.sign("uuid-1|999999");

    const rotatedKms = createKmsProvider({
      mode: "env",
      envSecret: "new-secret-key-654321",
      previousSecrets: ["old-secret-key-123456"]
    });
    assert.equal(rotatedKms.verify("uuid-1|999999", signedOld.sig).valid, true);
    assert.equal(rotatedKms.verify("uuid-1|999999", "deadbeef").valid, false);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("WebAuthn: đăng ký ES256, xác minh assertion, chống replay, origin giả và clone", async () => {
  await withServer(async ({ baseUrl }) => {
    const { publicKey, privateKey } = crypto.generateKeyPairSync("ec", { namedCurve: "P-256" });
    const publicKeyPem = publicKey.export({ type: "spki", format: "pem" });
    const credentialId = "cred-demo-es256-01";

    const reg = await jsonReq(baseUrl, "POST", "/api/auth/webauthn/register", { credentialId, publicKeyPem });
    assert.equal(reg.status, 200);
    assert.equal(reg.data.registered, true);

    function signAssertion(challenge, origin, signCount) {
      const clientDataBuf = Buffer.from(JSON.stringify({ type: "webauthn.get", challenge, origin }), "utf8");
      const authDataBuf = webauthn.buildVirtualAuthenticatorData({ rpId: "localhost", signCount });
      const payload = Buffer.concat([authDataBuf, crypto.createHash("sha256").update(clientDataBuf).digest()]);
      const sig = crypto.sign("sha256", payload, privateKey);
      return {
        credentialId,
        challenge,
        clientDataJSON: clientDataBuf.toString("base64url"),
        authenticatorData: authDataBuf.toString("base64url"),
        signature: sig.toString("base64url")
      };
    }

    // 1. Assertion hợp lệ
    const opt1 = await jsonReq(baseUrl, "POST", "/api/auth/webauthn/options");
    const assertion1 = signAssertion(opt1.data.challenge, "http://localhost:3000", 1);
    const ok = await jsonReq(baseUrl, "POST", "/api/auth/webauthn/verify", assertion1);
    assert.equal(ok.status, 200);
    assert.equal(ok.data.code, "PASSKEY_OK");
    assert.ok(ok.setCookie && ok.setCookie.includes("HttpOnly"));

    // 2. Replay cùng challenge bị từ chối
    const replay = await jsonReq(baseUrl, "POST", "/api/auth/webauthn/verify", assertion1);
    assert.equal(replay.status, 401);
    assert.equal(replay.data.code, "CHALLENGE_NOT_FOUND");

    // 3. Origin giả (phishing) bị từ chối
    const opt2 = await jsonReq(baseUrl, "POST", "/api/auth/webauthn/options");
    const phish = await jsonReq(
      baseUrl,
      "POST",
      "/api/auth/webauthn/verify",
      signAssertion(opt2.data.challenge, "https://giaohang-xacnhan.example", 2)
    );
    assert.equal(phish.status, 401);
    assert.equal(phish.data.code, "ORIGIN_MISMATCH");

    // 4. signCount không tăng (authenticator bị sao chép) bị từ chối
    const opt3 = await jsonReq(baseUrl, "POST", "/api/auth/webauthn/options");
    const cloned = await jsonReq(
      baseUrl,
      "POST",
      "/api/auth/webauthn/verify",
      signAssertion(opt3.data.challenge, "http://localhost:3000", 1)
    );
    assert.equal(cloned.status, 401);
    assert.equal(cloned.data.code, "CLONED_AUTHENTICATOR");
  }, { allowedOrigins: ["http://localhost:3000", "https://giaohang.example"] });
});

test("TOTP production: mặc định ẩn mã preview và khóa HTTP 429 sau 5 lần sai", async () => {
  await withServer(async ({ baseUrl }) => {
    const info = await jsonReq(baseUrl, "GET", "/api/auth/totp-info");
    assert.equal(info.status, 200);
    assert.equal(info.data.previewEnabled, false);
    assert.equal(info.data.currentCode, undefined);
    assert.equal(info.data.secretBase32, undefined);

    for (let i = 0; i < 5; i++) {
      const bad = await jsonReq(baseUrl, "POST", "/api/auth/login", {
        mode: "after",
        domain: "giaohang.example",
        method: "password_otp",
        totpCode: "000000"
      });
      assert.equal(bad.status, 401);
    }
    const locked = await jsonReq(baseUrl, "POST", "/api/auth/login", {
      mode: "after",
      domain: "giaohang.example",
      method: "password_otp",
      totpCode: "000000"
    });
    assert.equal(locked.status, 429);
    assert.equal(locked.data.code, "TOTP_LOCKED");
  }, { allowTotpPreview: false });
});
