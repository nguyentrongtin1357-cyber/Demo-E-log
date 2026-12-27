const test = require("node:test");
const assert = require("node:assert/strict");
const { accessPolicy, data } = require("./helpers");

const order = data.ORDERS["10231"];
const base = { order, requester: "Shipper A", status: "Đang giao", distanceM: 300 };

test("đúng shipper, đang giao, trong 500 m -> cho phép, dùng số trung gian", () => {
  const r = accessPolicy.decideAddressAccess(base);
  assert.equal(r.decision, "allow");
  assert.ok(r.visibleFields.includes("proxyPhone"));
  assert.ok(!r.visibleFields.includes("phone"));
});

test("đúng ngay 500 m vẫn được xem; 501 m chỉ thấy phường", () => {
  assert.equal(accessPolicy.decideAddressAccess({ ...base, distanceM: 500 }).decision, "allow");
  const far = accessPolicy.decideAddressAccess({ ...base, distanceM: 501 });
  assert.equal(far.decision, "partial");
  assert.deepEqual(far.visibleFields, ["id", "ward"]);
});

test("sai shipper bị từ chối, kể cả người lạ", () => {
  assert.equal(accessPolicy.decideAddressAccess({ ...base, requester: "Shipper B" }).code, "NOT_ASSIGNED");
  assert.equal(accessPolicy.decideAddressAccess({ ...base, requester: "Người lạ" }).code, "NOT_ASSIGNED");
});

test("sai trạng thái bị từ chối", () => {
  assert.equal(accessPolicy.decideAddressAccess({ ...base, status: "Đã giao" }).code, "WRONG_STATUS");
  assert.equal(accessPolicy.decideAddressAccess({ ...base, status: "Chờ lấy" }).code, "WRONG_STATUS");
});

test("vị trí không hợp lệ bị từ chối", () => {
  assert.equal(accessPolicy.decideAddressAccess({ ...base, distanceM: null }).code, "INVALID_LOCATION");
  assert.equal(accessPolicy.decideAddressAccess({ ...base, distanceM: -5 }).code, "INVALID_LOCATION");
});

test("parseDistance: rỗng, chữ và số âm trả null", () => {
  assert.equal(accessPolicy.parseDistance(""), null);
  assert.equal(accessPolicy.parseDistance("  "), null);
  assert.equal(accessPolicy.parseDistance("abc"), null);
  assert.equal(accessPolicy.parseDistance("-1"), null);
  assert.equal(accessPolicy.parseDistance("250"), 250);
  assert.equal(accessPolicy.parseDistance("0"), 0);
});

test("hệ thống cũ lộ toàn bộ thông tin kể cả SĐT thật", () => {
  const r = accessPolicy.decideLegacyAccess();
  assert.ok(r.visibleFields.includes("phone"));
});

test("rate limit: đếm số lần từ chối liên tiếp và đặt lại khi truy vấn hợp lệ", () => {
  assert.equal(accessPolicy.nextDenialCount(0, "deny"), 1);
  assert.equal(accessPolicy.nextDenialCount(1, "deny"), 2);
  assert.equal(accessPolicy.nextDenialCount(2, "allow"), 0);
  assert.equal(accessPolicy.nextDenialCount(2, "partial"), 0);
  assert.equal(accessPolicy.isRateLimited(2, 3), false);
  assert.equal(accessPolicy.isRateLimited(3, 3), true);
});
