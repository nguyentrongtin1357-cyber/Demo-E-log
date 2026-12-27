/**
 * @file codLedger.js
 * Kịch bản 3 - Sổ cái COD với duyệt hai người và chuỗi kiểm toán.
 *
 * Quy trình sau khi bảo vệ:
 *   1. Người đề xuất (Lan) tạo đề xuất sửa COD  -> ghi một khối vào hash chain.
 *   2. Người duyệt (Minh) phê duyệt             -> ghi khối thứ hai, cập nhật checkpoint.
 *   Trước mỗi bước, hệ thống kiểm tra toàn vẹn chuỗi. Chuỗi bị can thiệp thì
 *   từ chối ghi thêm để kẻ gian không hợp thức hóa dữ liệu giả.
 *
 * Lớp này không đụng DOM và không tự lấy giờ: giờ hiển thị do bên gọi truyền vào
 * (`timeLabel`) để kết quả tái lập được khi kiểm thử.
 */
(function (root) {
  "use strict";

  const ELog = (root.ELog = root.ELog || {});
  const core = (ELog.core = ELog.core || {});
  const chainLib = core.hashChain || require("./hashChain");
  const { formatVnd } = core.format || require("./format");

  const Status = Object.freeze({
    PROPOSED: "PROPOSED",
    APPROVED: "APPROVED",
    PENDING_EXISTS: "PENDING_EXISTS",
    NO_PROPOSAL: "NO_PROPOSAL",
    SELF_APPROVAL_DENIED: "SELF_APPROVAL_DENIED",
    CHAIN_COMPROMISED: "CHAIN_COMPROMISED"
  });

  /** Nội dung khối khi kẻ gian sửa lén dòng đầu (dùng cho phần mô phỏng). */
  const TAMPERED_FIRST_CONTENT = "COD ban đầu: 100.000 đ (BỊ SỬA LÉN)";

  class CodLedger {
    constructor(state) {
      this._currentCod = state.currentCod;
      this._pending = null;
      this._proposer = null;
      this._chain = state.chain;
      this._checkpoint = state.checkpoint;
    }

    /** Tạo sổ cái mới với khối khởi tạo. */
    static async create({ initialCod, timeLabel }) {
      const content = `[${timeLabel}] COD ban đầu: ${formatVnd(initialCod)}`;
      const genesis = await chainLib.createBlock("Khởi tạo", content, chainLib.GENESIS);
      return new CodLedger({ currentCod: initialCod, chain: [genesis], checkpoint: genesis.hash });
    }

    /**
     * Chuyển chuỗi nhập thành số tiền COD hợp lệ.
     * @returns {number|null} null nếu rỗng, không phải số nguyên hoặc không dương.
     */
    static parseAmount(raw) {
      const text = String(raw).trim();
      if (text === "") return null;
      const value = Number(text);
      return Number.isInteger(value) && value > 0 ? value : null;
    }

    get currentCod() { return this._currentCod; }
    get pending() { return this._pending; }
    get proposer() { return this._proposer; }
    get checkpoint() { return this._checkpoint; }
    /** Bản sao nông của chuỗi để giao diện vẽ, tránh bị sửa ngoài ý muốn. */
    get chain() { return this._chain.map((block) => ({ ...block })); }

    _last() { return this._chain[this._chain.length - 1]; }

    /** Kiểm tra toàn vẹn chuỗi so với checkpoint. */
    verify() {
      return chainLib.verifyChain(this._chain, this._checkpoint);
    }

    /**
     * TRƯỚC khi bảo vệ: sửa thẳng, không duyệt, không băm.
     * Khối ghi lại chỉ mang tính hiển thị (hash rỗng).
     */
    directEdit(amount, timeLabel) {
      const from = this._currentCod;
      this._currentCod = amount;
      this._chain.push({
        step: "Sửa trực tiếp",
        content: `[${timeLabel}] Đổi COD: ${formatVnd(from)} → ${formatVnd(amount)} (không cần duyệt)`,
        prev: chainLib.GENESIS,
        hash: ""
      });
      return { from, to: amount };
    }

    /** SAU khi bảo vệ - bước 1: người đề xuất (mặc định Lan). */
    async propose(amount, timeLabel, proposer = "Lan") {
      if (this._pending !== null) {
        return { status: Status.PENDING_EXISTS, pending: this._pending, proposer: this._proposer };
      }
      const check = await this.verify();
      if (!check.valid) {
        this._pending = null;
        this._proposer = null;
        return { status: Status.CHAIN_COMPROMISED, failure: check };
      }
      const content =
        `[${timeLabel}] ${proposer} đề xuất: ${formatVnd(this._currentCod)} → ${formatVnd(amount)} (chờ duyệt)`;
      const block = await chainLib.createBlock(`${proposer} đề xuất`, content, this._last().hash);
      this._chain.push(block);
      this._checkpoint = block.hash;
      this._pending = amount;
      this._proposer = proposer;
      return { status: Status.PROPOSED, from: this._currentCod, to: amount, proposer, hash: block.hash };
    }

    /** SAU khi bảo vệ - bước 2: người duyệt khác với người đề xuất (mặc định Minh). */
    async approve(timeLabel, approver = "Minh") {
      if (this._pending === null) return { status: Status.NO_PROPOSAL };
      if (approver === this._proposer) {
        return { status: Status.SELF_APPROVAL_DENIED, proposer: this._proposer, approver };
      }
      const check = await this.verify();
      if (!check.valid) return { status: Status.CHAIN_COMPROMISED, failure: check };

      const content =
        `[${timeLabel}] ${approver} duyệt COD: ${formatVnd(this._currentCod)} → ${formatVnd(this._pending)}`;
      const block = await chainLib.createBlock(`${approver} duyệt`, content, this._last().hash);
      this._chain.push(block);
      this._currentCod = this._pending;
      this._checkpoint = block.hash;
      this._pending = null;
      this._proposer = null;
      return { status: Status.APPROVED, approver, hash: block.hash };
    }

    /** Mô phỏng kẻ gian sửa lén nội dung khối đầu tiên, giữ nguyên hash cũ. */
    tamperFirstBlock(newAmount) {
      const amount = Number.isInteger(newAmount) && newAmount > 0 ? newAmount : null;
      this._chain[0].content = amount !== null
        ? `COD ban đầu: ${formatVnd(amount)} (BỊ SỬA LÉN)`
        : TAMPERED_FIRST_CONTENT;
      return this._chain[0].content;
    }

    /**
     * Mô phỏng kẻ gian tính lại cả chuỗi để che dấu vết (nhưng không sửa được
     * checkpoint lưu độc lập).
     */
    async rehash() {
      const { chain, lastHash } = await chainLib.rehashChain(this._chain);
      this._chain = chain;
      return { lastHash, matchesCheckpoint: lastHash === this._checkpoint };
    }
  }

  const api = { CodLedger, Status, TAMPERED_FIRST_CONTENT };
  core.codLedger = api;
  if (typeof module !== "undefined" && module.exports) module.exports = api;
})(typeof globalThis !== "undefined" ? globalThis : window);
