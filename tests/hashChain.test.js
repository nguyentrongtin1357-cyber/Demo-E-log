const test = require("node:test");
const assert = require("node:assert/strict");
const { hashChain, codLedger } = require("./helpers");

const { CodLedger, Status } = codLedger;
const T = "10:00:00";

test("chuỗi mới tạo hợp lệ", async () => {
  const ledger = await CodLedger.create({ initialCod: 500000, timeLabel: T });
  assert.equal((await ledger.verify()).valid, true);
});

test("quy trình đề xuất rồi duyệt ghi hai khối và đổi COD", async () => {
  const ledger = await CodLedger.create({ initialCod: 500000, timeLabel: T });
  assert.equal((await ledger.propose(350000, T)).status, Status.PROPOSED);
  assert.equal(ledger.currentCod, 500000, "chưa duyệt thì COD chưa đổi");
  assert.equal((await ledger.approve(T)).status, Status.APPROVED);
  assert.equal(ledger.currentCod, 350000);
  assert.equal(ledger.chain.length, 3);
  assert.equal((await ledger.verify()).valid, true);
});

test("không duyệt được khi chưa có đề xuất; không đề xuất chồng", async () => {
  const ledger = await CodLedger.create({ initialCod: 500000, timeLabel: T });
  assert.equal((await ledger.approve(T)).status, Status.NO_PROPOSAL);
  await ledger.propose(350000, T);
  assert.equal((await ledger.propose(300000, T)).status, Status.PENDING_EXISTS);
});

test("sửa lén khối cũ bị phát hiện và chỉ ra đúng bước", async () => {
  const ledger = await CodLedger.create({ initialCod: 500000, timeLabel: T });
  await ledger.propose(350000, T);
  ledger.tamperFirstBlock();
  const check = await ledger.verify();
  assert.equal(check.valid, false);
  assert.equal(check.code, hashChain.Failure.BLOCK_MISMATCH);
  assert.equal(check.step, "Khởi tạo");
});

test("chuỗi bị can thiệp thì từ chối đề xuất và duyệt", async () => {
  const ledger = await CodLedger.create({ initialCod: 500000, timeLabel: T });
  ledger.tamperFirstBlock();
  assert.equal((await ledger.propose(350000, T)).status, Status.CHAIN_COMPROMISED);

  const ledger2 = await CodLedger.create({ initialCod: 500000, timeLabel: T });
  await ledger2.propose(350000, T);
  ledger2.tamperFirstBlock();
  assert.equal((await ledger2.approve(T)).status, Status.CHAIN_COMPROMISED);
});

test("kẻ gian tính lại cả chuỗi vẫn bị checkpoint độc lập phát hiện", async () => {
  const ledger = await CodLedger.create({ initialCod: 500000, timeLabel: T });
  await ledger.propose(350000, T);
  ledger.tamperFirstBlock();
  const { matchesCheckpoint } = await ledger.rehash();
  assert.equal(matchesCheckpoint, false);
  const check = await ledger.verify();
  assert.equal(check.valid, false);
  assert.equal(check.code, hashChain.Failure.CHECKPOINT_MISMATCH);
});

test("tính lại chuỗi chưa bị sửa vẫn khớp checkpoint", async () => {
  const ledger = await CodLedger.create({ initialCod: 500000, timeLabel: T });
  await ledger.propose(350000, T);
  assert.equal((await ledger.rehash()).matchesCheckpoint, true);
});

test("parseAmount chỉ nhận số nguyên dương", () => {
  assert.equal(CodLedger.parseAmount("350000"), 350000);
  for (const bad of ["", "  ", "0", "-5", "1.5", "abc"]) {
    assert.equal(CodLedger.parseAmount(bad), null, `"${bad}" phải bị từ chối`);
  }
});

test("sửa thẳng (hệ thống cũ) đổi COD ngay, không có hash", async () => {
  const ledger = await CodLedger.create({ initialCod: 500000, timeLabel: T });
  ledger.directEdit(100000, T);
  assert.equal(ledger.currentCod, 100000);
  assert.equal(ledger.chain[1].hash, "");
});

test("từ chối tự duyệt đề xuất của chính mình (Separation of Duties)", async () => {
  const ledger = await CodLedger.create({ initialCod: 500000, timeLabel: T });
  await ledger.propose(350000, T, "Lan");
  const selfApprove = await ledger.approve(T, "Lan");
  assert.equal(selfApprove.status, Status.SELF_APPROVAL_DENIED);
  assert.equal(ledger.currentCod, 500000);
  assert.equal((await ledger.approve(T, "Minh")).status, Status.APPROVED);
  assert.equal(ledger.currentCod, 350000);
});
