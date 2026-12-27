const test = require("node:test");
const assert = require("node:assert/strict");
const { crypto } = require("./helpers");

test("SHA-256 khớp vector chuẩn của 'abc'", async () => {
  assert.equal(
    await crypto.sha256Hex("abc"),
    "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
  );
});

test("HMAC-SHA256 khớp vector RFC 4231 (test case 2)", async () => {
  assert.equal(
    await crypto.hmacSha256Hex("Jefe", "what do ya want for nothing?"),
    "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
  );
});

test("timingSafeEqualHex: bằng nhau, khác nhau và khác độ dài", () => {
  assert.equal(crypto.timingSafeEqualHex("abcd", "abcd"), true);
  assert.equal(crypto.timingSafeEqualHex("abcd", "abce"), false);
  assert.equal(crypto.timingSafeEqualHex("abcd", "abc"), false);
});
