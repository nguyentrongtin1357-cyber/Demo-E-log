/**
 * @file tab3.js
 * Giao diện kịch bản 3: Sửa COD và chuỗi kiểm toán.
 * Trạng thái sổ cái và các quy tắc nằm ở core.codLedger; tại đây chỉ điều phối
 * thao tác, vẽ bảng chuỗi và hiển thị kết quả.
 */
(function (root) {
  "use strict";

  const ELog = root.ELog;
  const { codLedger, hashChain, format } = ELog.core;
  const { config } = ELog;
  const { byId, esc, showMessage, hideResult, timeLabel } = ELog.ui.dom;
  const copy = ELog.ui.copy;

  const { CodLedger, Status } = codLedger;
  const { formatVnd, shortHash } = format;
  const RESULT = "t3Result";
  const mono = (text) => `<span class="mono">${esc(text)}</span>`;

  /** Mô tả lý do chuỗi mất toàn vẹn. */
  function describeFailure(failure) {
    return failure.code === hashChain.Failure.BLOCK_MISMATCH
      ? `Sai lệch tại bước "${failure.step}".`
      : "Hash cuối không khớp với checkpoint độc lập.";
  }

  const MSG = {
    invalidAmount: () => ({
      type: "deny",
      title: "SỐ TIỀN COD KHÔNG HỢP LỆ",
      body: "<p>Vui lòng nhập số tiền COD là số nguyên dương (lớn hơn 0).</p>",
      explain: "Hệ thống chỉ chấp nhận số tiền COD nguyên dương hợp lệ."
    }),
    unchanged: (amount) => ({
      type: "deny",
      title: "SỐ TIỀN COD KHÔNG THAY ĐỔI",
      body: `<p>Số tiền mới (${esc(formatVnd(amount))}) trùng với số tiền COD hiện tại.</p>`,
      explain: "Vui lòng nhập số tiền khác với giá trị hiện tại để thực hiện thay đổi."
    }),
    directEdit: ({ from, to }) => ({
      type: "deny",
      title: "ĐÃ SỬA COD NGAY LẬP TỨC (KHÔNG KIỂM SOÁT)",
      body: `<p>COD đổi từ ${esc(formatVnd(from))} thành ${esc(formatVnd(to))} chỉ với một thao tác.</p>`,
      explain: "Không có bước duyệt chéo và không có chuỗi băm kiểm toán nên một cá nhân có thể tự ý sửa số tiền."
    }),
    pendingExists: ({ pending }) => ({
      type: "info",
      title: "ĐANG CÓ ĐỀ XUẤT CHỜ MINH DUYỆT",
      body: `<p>Đề xuất sửa COD thành <strong>${esc(formatVnd(pending))}</strong> đang chờ Minh duyệt. Hãy bấm <strong>Minh duyệt</strong> hoặc <strong>Làm lại</strong>.</p>`,
      explain: "Cần phê duyệt hoặc đặt lại trước khi tạo đề xuất mới."
    }),
    proposeRejected: ({ failure }) => ({
      type: "deny",
      title: "TỪ CHỐI ĐỀ XUẤT: CHUỖI ĐÃ BỊ CAN THIỆP",
      body: `<p>${esc(describeFailure(failure))} Không thể ghi đề xuất mới khi chuỗi không toàn vẹn.</p>`,
      explain: "Hệ thống kiểm tra toàn vẹn chuỗi trước khi ghi nhận bước mới."
    }),
    proposed: ({ from, to }) => ({
      type: "info",
      title: "ĐÃ GHI ĐỀ XUẤT — CHỜ MINH DUYỆT",
      body: `<p>Lan đã đề xuất sửa COD từ ${esc(formatVnd(from))} thành ${esc(formatVnd(to))} và ghi vào hash chain. Thay đổi chưa có hiệu lực.</p>`,
      explain: "Cơ chế duyệt hai người tách biệt người đề xuất (Lan) và người phê duyệt (Minh), mọi bước đều được băm lại."
    }),
    noProposal: () => ({
      type: "deny",
      title: "CHƯA CÓ ĐỀ XUẤT",
      body: "<p>Cần Lan đề xuất sửa COD trước khi Minh duyệt.</p>",
      explain: "Quy trình bắt buộc phải có bước đề xuất hợp lệ trước khi phê duyệt."
    }),
    approveRejected: ({ failure }) => ({
      type: "deny",
      title: "TỪ CHỐI DUYỆT: CHUỖI ĐÃ BỊ CAN THIỆP",
      body: `<p>${esc(describeFailure(failure))} Không thể ghi đè checkpoint khi chuỗi hiện tại không toàn vẹn.</p>`,
      explain: "Hệ thống kiểm tra toàn vẹn chuỗi trước khi duyệt để ngăn kẻ gian hợp thức hóa dữ liệu giả."
    }),
    approved: ({ hash }) => ({
      type: "allow",
      title: "ĐÃ DUYỆT VÀ GHI VÀO HASH CHAIN",
      body: `<p>Minh đã duyệt. Hash mới: ${mono(shortHash(hash))}</p>`,
      explain: "Thay đổi được xác nhận bởi hai người và khóa vào chuỗi hash SHA-256."
    }),
    tampered: () => ({
      type: "deny",
      title: "ĐÃ SỬA LÉN BẢN GHI CŨ",
      body: "<p>Nội dung dòng đầu bị sửa thành 100.000 đ nhưng mã hash cũ vẫn giữ nguyên.</p>",
      explain: "Dữ liệu bị thay đổi làm mất khớp với mã hash đã lưu."
    }),
    rehashed: ({ lastHash, matchesCheckpoint }) => ({
      type: matchesCheckpoint ? "allow" : "deny",
      title: matchesCheckpoint ? "ĐÃ TÍNH LẠI CHUỖI (VẪN KHỚP CHECKPOINT)" : "ĐÃ TÍNH LẠI TOÀN BỘ CHUỖI",
      body: `<p>Hash cuối mới là ${mono(shortHash(lastHash))} (${matchesCheckpoint ? "khớp" : "khác"} với checkpoint mới nhất).</p>`,
      explain: matchesCheckpoint
        ? "Chuỗi chưa bị sửa nên tính lại vẫn ra đúng checkpoint mới nhất."
        : "Kẻ gian có thể tính lại cả chuỗi hash, nhưng không thể sửa checkpoint đã lưu độc lập."
    }),
    checkpointOk: ({ checkpoint }) => ({
      type: "allow",
      title: "ĐỐI CHIẾU CHECKPOINT: KHỚP",
      body: `<p>Toàn bộ chuỗi hợp lệ và khớp với checkpoint: ${mono(shortHash(checkpoint))}</p>`,
      explain: "Chuỗi nhật ký COD toàn vẹn, không có dấu hiệu bị sửa lén."
    }),
    checkpointFailed: ({ failure, checkpoint }) => ({
      type: "deny",
      title: "PHÁT HIỆN SỬA LÉN (KHÔNG KHỚP)",
      body: `<p>${esc(describeFailure(failure))}<br>Checkpoint: ${mono(shortHash(checkpoint))}</p>`,
      explain: "Kiểm tra lại từng mắt xích và đối chiếu với checkpoint giúp phát hiện ngay mọi hành vi sửa lén."
    })
  };

  function create(app) {
    let ledger = null;
    let busy = false;

    const isAfter = () => app.getMode() === "after";

    /** Chạy một thao tác bất đồng bộ, chặn bấm chồng khi đang băm. */
    async function exclusive(task) {
      if (busy) return;
      busy = true;
      try {
        await task();
      } finally {
        busy = false;
      }
    }

    function renderChain() {
      const showHash = isAfter();
      byId("t3ChainBody").innerHTML = ledger.chain
        .map((block) =>
          `<tr>
          <td>${esc(block.step)}</td>
          <td>${esc(block.content)}</td>
          <td class="mono">${showHash ? esc(shortHash(block.hash)) : "Không có"}</td>
        </tr>`)
        .join("");
    }

    function updateButtons() {
      const enabled = isAfter();
      ["t3BtnApprove", "t3BtnTamper", "t3BtnRehash", "t3BtnCheckpoint"].forEach((id) => {
        byId(id).disabled = !enabled;
      });
    }

    async function reset() {
      ledger = await CodLedger.create({ initialCod: config.INITIAL_COD, timeLabel: timeLabel() });
      renderChain();
      hideResult(RESULT);
      byId("t3Amount").value = "350000";
      updateButtons();
    }

    const propose = () => exclusive(async () => {
      const amount = CodLedger.parseAmount(byId("t3Amount").value);
      if (amount === null) return showMessage(RESULT, MSG.invalidAmount());
      if (amount === ledger.currentCod) return showMessage(RESULT, MSG.unchanged(amount));

      if (!isAfter()) {
        const change = ledger.directEdit(amount, timeLabel());
        renderChain();
        return showMessage(RESULT, MSG.directEdit(change));
      }

      const outcome = await ledger.propose(amount, timeLabel());
      if (outcome.status === Status.PENDING_EXISTS) return showMessage(RESULT, MSG.pendingExists(outcome));
      if (outcome.status === Status.CHAIN_COMPROMISED) return showMessage(RESULT, MSG.proposeRejected(outcome));
      renderChain();
      showMessage(RESULT, MSG.proposed(outcome));
    });

    const approve = () => exclusive(async () => {
      const outcome = await ledger.approve(timeLabel());
      if (outcome.status === Status.NO_PROPOSAL) return showMessage(RESULT, MSG.noProposal());
      if (outcome.status === Status.CHAIN_COMPROMISED) return showMessage(RESULT, MSG.approveRejected(outcome));
      renderChain();
      showMessage(RESULT, MSG.approved(outcome));
    });

    function tamper() {
      ledger.tamperFirstBlock();
      byId("t3BtnTamper").disabled = true;
      renderChain();
      showMessage(RESULT, MSG.tampered());
    }

    async function rehash() {
      const outcome = await ledger.rehash();
      renderChain();
      showMessage(RESULT, MSG.rehashed(outcome));
    }

    async function checkCheckpoint() {
      const failure = await ledger.verify();
      const checkpoint = ledger.checkpoint;
      showMessage(RESULT, failure.valid ? MSG.checkpointOk({ checkpoint }) : MSG.checkpointFailed({ failure, checkpoint }));
    }

    return {
      bind() {
        byId("t3Amount").addEventListener("input", () => hideResult(RESULT));
        byId("t3BtnPropose").addEventListener("click", propose);
        byId("t3BtnApprove").addEventListener("click", approve);
        byId("t3BtnTamper").addEventListener("click", tamper);
        byId("t3BtnRehash").addEventListener("click", rehash);
        byId("t3BtnCheckpoint").addEventListener("click", checkCheckpoint);
        byId("t3BtnReset").addEventListener("click", reset);
      },
      applyMode(mode) {
        byId("tab3Desc").textContent = copy.descriptions.tab3[mode];
        byId("t3BtnPropose").textContent = copy.proposeButton[mode];
      },
      reset
    };
  }

  ELog.ui.createTab3 = create;
})(typeof globalThis !== "undefined" ? globalThis : window);
