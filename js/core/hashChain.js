/**
 * @file hashChain.js
 * Chuỗi băm (hash chain) cho nhật ký kiểm toán.
 *
 * Mỗi khối chứa băm của khối trước:
 *     hash(i) = SHA-256( nội_dung(i) + "|PREV:" + hash(i-1) )
 * Sửa hoặc xóa một khối giữa chuỗi làm hash phía sau sai lệch. Để chặn kẻ gian
 * tính lại cả chuỗi, hash cuối được lưu riêng ở một "checkpoint" độc lập.
 */
(function (root) {
  "use strict";

  const ELog = (root.ELog = root.ELog || {});
  const core = (ELog.core = ELog.core || {});
  const { sha256Hex } = core.crypto || require("./crypto");

  /** Giá trị "prev" của khối đầu tiên. */
  const GENESIS = "0";

  const Failure = Object.freeze({
    BLOCK_MISMATCH: "BLOCK_MISMATCH",
    CHECKPOINT_MISMATCH: "CHECKPOINT_MISMATCH"
  });

  /** Tính hash của một khối từ nội dung và hash khối trước. */
  function hashBlock(content, prev) {
    return sha256Hex(`${content}|PREV:${prev}`);
  }

  /** Tạo một khối mới nối vào sau khối có hash là `prev`. */
  async function createBlock(step, content, prev) {
    return { step, content, prev, hash: await hashBlock(content, prev) };
  }

  /**
   * Kiểm tra toàn vẹn: từng khối phải khớp `prev` và hash tính lại, và hash cuối
   * phải khớp checkpoint.
   * @returns {Promise<{valid: boolean, code?: string, step?: string, computedLast: string}>}
   */
  async function verifyChain(chain, checkpoint) {
    let prev = GENESIS;
    for (const block of chain) {
      const expected = await hashBlock(block.content, prev);
      if (block.prev !== prev || block.hash !== expected) {
        return { valid: false, code: Failure.BLOCK_MISMATCH, step: block.step, computedLast: expected };
      }
      prev = expected;
    }
    if (prev !== checkpoint) {
      return { valid: false, code: Failure.CHECKPOINT_MISMATCH, computedLast: prev };
    }
    return { valid: true, computedLast: prev };
  }

  /**
   * Tính lại toàn bộ chuỗi từ nội dung hiện có (mô phỏng kẻ gian che dấu vết).
   * @returns {Promise<{chain: object[], lastHash: string}>}
   */
  async function rehashChain(chain) {
    const rebuilt = [];
    let prev = GENESIS;
    for (const block of chain) {
      const hash = await hashBlock(block.content, prev);
      rebuilt.push({ ...block, prev, hash });
      prev = hash;
    }
    return { chain: rebuilt, lastHash: prev };
  }

  const api = { GENESIS, Failure, hashBlock, createBlock, verifyChain, rehashChain };
  core.hashChain = api;
  if (typeof module !== "undefined" && module.exports) module.exports = api;
})(typeof globalThis !== "undefined" ? globalThis : window);
