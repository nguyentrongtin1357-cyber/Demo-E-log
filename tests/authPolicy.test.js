const test = require("node:test");
const assert = require("node:assert/strict");
const { authPolicy: auth, config } = require("./helpers");

const REAL = config.TRUSTED_DOMAIN;
const FAKE = config.PHISHING_DOMAIN;

test("passkey trên trang giả bị từ chối vì sai tên miền, không tạo phiên", () => {
  const r = auth.protectedLogin({ domain: FAKE, method: "passkey", isNewDevice: false });
  assert.equal(r.code, "PASSKEY_ORIGIN_MISMATCH");
  assert.equal(r.session.loggedIn, false);
});

test("TOTP trên trang giả vẫn bị lộ nhưng phiên bị coi là thiết bị mới", () => {
  const r = auth.protectedLogin({ domain: FAKE, method: "password_otp", isNewDevice: false });
  assert.equal(r.code, "CREDENTIALS_PHISHED_RESTRICTED");
  assert.equal(r.session.isNewDevice, true);
});

test("passkey trên trang thật, TOTP thiết bị quen và TOTP thiết bị mới", () => {
  assert.equal(auth.protectedLogin({ domain: REAL, method: "passkey", isNewDevice: true }).code, "PASSKEY_OK");
  assert.equal(auth.protectedLogin({ domain: REAL, method: "password_otp", isNewDevice: false }).code, "TOTP_TRUSTED_OK");
  assert.equal(auth.protectedLogin({ domain: REAL, method: "password_otp", isNewDevice: true }).code, "TOTP_NEW_DEVICE_RESTRICTED");
});

test("hệ thống cũ: trang giả lấy được tài khoản", () => {
  const r = auth.legacyLogin({ domain: FAKE, method: "passkey", isNewDevice: false });
  assert.equal(r.code, "LEGACY_PHISHED");
  assert.equal(r.passkeyRequested, true);
  assert.equal(r.session.loggedIn, true);
});

test("đổi tài khoản nhận tiền: chưa đăng nhập luôn bị từ chối", () => {
  assert.equal(auth.decidePayoutChange(auth.NO_SESSION, true).code, "NOT_LOGGED_IN");
  assert.equal(auth.decidePayoutChange(auth.NO_SESSION, false).code, "NOT_LOGGED_IN");
});

test("đổi tài khoản nhận tiền: hệ thống cũ đổi ngay", () => {
  const sess = auth.legacyLogin({ domain: REAL, method: "password_otp", isNewDevice: false }).session;
  assert.equal(auth.decidePayoutChange(sess, false).code, "IMMEDIATE_CHANGE");
});

test("đổi tài khoản nhận tiền: phiên TOTP thiết bị mới bị khóa, còn lại chờ 24 giờ", () => {
  const locked = auth.protectedLogin({ domain: REAL, method: "password_otp", isNewDevice: true }).session;
  assert.equal(auth.decidePayoutChange(locked, true).code, "LOCKED_NEW_DEVICE");

  const passkey = auth.protectedLogin({ domain: REAL, method: "passkey", isNewDevice: false }).session;
  const queued = auth.decidePayoutChange(passkey, true);
  assert.equal(queued.code, "QUEUED_FOR_REVIEW");
  assert.equal(queued.holdHours, 24);
});

test("chủ tài khoản hủy yêu cầu đổi tài khoản nhận tiền và thu hồi phiên", () => {
  const r = auth.revokeAndCancelPayout();
  assert.equal(r.code, "CANCELLED_BY_OWNER");
  assert.equal(r.session.loggedIn, false);
});
