const test = require("node:test");
const assert = require("node:assert/strict");
const { format } = require("./helpers");

test("formatVnd dùng dấu chấm ngăn cách hàng nghìn", () => {
  assert.equal(format.formatVnd(500000), "500.000 đ");
  assert.equal(format.formatVnd(350000), "350.000 đ");
});

test("shortHash rút gọn 16 ký tự kèm dấu ba chấm", () => {
  assert.equal(format.shortHash("0123456789abcdef0123"), "0123456789abcdef...");
});
