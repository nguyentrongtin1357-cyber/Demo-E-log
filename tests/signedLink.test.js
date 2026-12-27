const test = require("node:test");
const assert = require("node:assert/strict");
const { signedLink, data } = require("./helpers");

const SECRET = "test-only-hmac-key";
const NOW = 1_700_000_000;
const uuidA = data.ORDERS["10231"].uuid;
const uuidB = data.ORDERS["10232"].uuid;

test("link hợp lệ trong thời hạn được chấp nhận", async () => {
  const link = await signedLink.issue(uuidA, NOW, 3600, SECRET);
  assert.equal(link.exp, NOW + 3600);
  assert.deepEqual(await signedLink.verify(link, NOW + 10, SECRET), { valid: true, code: "OK" });
});

test("đổi uuid sang đơn khác làm chữ ký sai", async () => {
  const link = await signedLink.issue(uuidA, NOW, 3600, SECRET);
  const r = await signedLink.verify({ ...link, uuid: uuidB }, NOW, SECRET);
  assert.equal(r.code, "BAD_SIGNATURE");
});

test("kéo dài exp làm chữ ký sai", async () => {
  const link = await signedLink.issue(uuidA, NOW, 3600, SECRET);
  const r = await signedLink.verify({ ...link, exp: link.exp + 86400 }, NOW, SECRET);
  assert.equal(r.code, "BAD_SIGNATURE");
});

test("chữ ký đúng nhưng quá hạn thì bị từ chối", async () => {
  const link = await signedLink.issue(uuidA, NOW, 3600, SECRET);
  assert.equal((await signedLink.verify(link, link.exp, SECRET)).valid, true, "đúng giây hết hạn vẫn hợp lệ");
  assert.equal((await signedLink.verify(link, link.exp + 1, SECRET)).code, "EXPIRED");
});

test("ký bằng khóa khác bị từ chối", async () => {
  const link = await signedLink.issue(uuidA, NOW, 3600, "khoa-gia-mao");
  assert.equal((await signedLink.verify(link, NOW, SECRET)).code, "BAD_SIGNATURE");
});

test("link bị thu hồi dù chữ ký đúng và còn hạn vẫn bị từ chối", async () => {
  const link = await signedLink.issue(uuidA, NOW, 3600, SECRET);
  const rSet = await signedLink.verify(link, NOW + 10, SECRET, new Set([link.sig]));
  assert.equal(rSet.valid, false);
  assert.equal(rSet.code, "REVOKED");
  const rArr = await signedLink.verify(link, NOW + 10, SECRET, [link.sig]);
  assert.equal(rArr.code, "REVOKED");
});
