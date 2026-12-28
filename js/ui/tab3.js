/**
 * @file tab3.js
 * Giao diện kịch bản 3: Sửa COD và chuỗi kiểm toán.
 * Toàn bộ hash chain SHA-256, checkpoint độc lập và SoD lưu/thực thi trên SQLite phía server.
 */
(function (root) {
  "use strict";

  const ELog = root.ELog;
  const { codLedger, hashChain, format } = ELog.core;
  const { byId, esc, showMessage, hideResult } = ELog.ui.dom;
  const { api } = ELog.ui;
  const copy = ELog.ui.copy;

  const { Status } = codLedger;
  const { formatVnd, shortHash } = format;
  const RESULT = "t3Result";
  const mono = (text) => `<span class="mono">${esc(text)}</span>`;

  function describeFailure(failure) {
    return failure.code === hashChain.Failure.BLOCK_MISMATCH
      ? `Sai lệch tại bước "${failure.step}".`
      : "Mã băm cuối không khớp với mốc đối chiếu độc lập.";
  }

  const MSG = {
    invalidAmount: () => ({
      type: "deny",
      title: "SỐ TIỀN COD KHÔNG HỢP LỆ",
      body: "<p>Vui lòng nhập số tiền COD là số nguyên dương (lớn hơn 0).</p>",
      explain: "Server chỉ chấp nhận số tiền COD nguyên dương hợp lệ."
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
    pendingExists: ({ pending, proposer }) => ({
      type: "info",
      title: "ĐANG CÓ ĐỀ XUẤT CHỜ DUYỆT",
      body: `<p>Đề xuất sửa COD thành <strong>${esc(formatVnd(pending))}</strong> (do ${esc(proposer)} tạo) đang chờ duyệt. Hãy chọn người duyệt khác và bấm <strong>Duyệt đề xuất</strong>.</p>`,
      explain: "Cần phê duyệt hoặc đặt lại trước khi tạo đề xuất mới."
    }),
    proposeRejected: ({ failure }) => ({
      type: "deny",
      title: "TỪ CHỐI ĐỀ XUẤT: CHUỖI ĐÃ BỊ CAN THIỆP",
      body: `<p>${esc(describeFailure(failure))} Không thể ghi đề xuất mới khi chuỗi không toàn vẹn.</p>`,
      explain: "Hệ thống kiểm tra toàn vẹn chuỗi trước khi ghi nhận bước mới."
    }),
    proposed: ({ from, to, proposer }) => ({
      type: "info",
      title: "ĐÃ GHI ĐỀ XUẤT — CHỜ NGƯỜI KHÁC DUYỆT",
      body: `<p>${esc(proposer)} đã đề xuất sửa COD từ ${esc(formatVnd(from))} thành ${esc(formatVnd(to))} và ghi vào chuỗi kiểm toán. Thay đổi chưa có hiệu lực.</p>`,
      explain: "Cơ chế phân tách nhiệm vụ (Separation of Duties) yêu cầu người duyệt khác với người đề xuất."
    }),
    noProposal: () => ({
      type: "deny",
      title: "CHƯA CÓ ĐỀ XUẤT",
      body: "<p>Cần tạo đề xuất sửa COD trước khi thực hiện duyệt.</p>",
      explain: "Quy trình bắt buộc phải có bước đề xuất hợp lệ trước khi phê duyệt."
    }),
    selfApprovalDenied: ({ proposer, approver }) => ({
      type: "deny",
      title: "TỪ CHỐI: KHÔNG ĐƯỢC TỰ DUYỆT ĐỀ XUẤT CỦA CHÍNH MÌNH",
      body: `<p>${esc(approver)} đang cố duyệt đề xuất do chính ${esc(proposer)} tạo ra. Server yêu cầu một người khác phê duyệt.</p>`,
      explain: "Nguyên tắc bốn mắt (Separation of Duties) ngăn chặn gian lận khi một cá nhân vừa lập đề xuất vừa tự duyệt."
    }),
    approveRejected: ({ failure }) => ({
      type: "deny",
      title: "TỪ CHỐI DUYỆT: CHUỖI ĐÃ BỊ CAN THIỆP",
      body: `<p>${esc(describeFailure(failure))} Không thể ghi đè checkpoint khi chuỗi hiện tại không toàn vẹn.</p>`,
      explain: "Server kiểm tra toàn vẹn chuỗi trước khi duyệt để ngăn kẻ gian hợp thức hóa dữ liệu giả."
    }),
    approved: ({ approver, hash }) => ({
      type: "allow",
      title: "ĐÃ DUYỆT VÀ KHÓA VÀO CHUỖI KIỂM TOÁN",
      body: `<p>${esc(approver)} đã duyệt. Mã băm mới: ${mono(shortHash(hash))}</p>`,
      explain: "Thay đổi được xác nhận bởi hai người khác nhau và ghi nhận vào chuỗi kiểm toán SHA-256."
    }),
    tampered: (amount) => ({
      type: "deny",
      title: "ĐÃ SỬA LÉN BẢN GHI CŨ",
      body: `<p>Nội dung dòng đầu bị sửa thành <strong>${esc(formatVnd(amount))}</strong> nhưng mã băm cũ vẫn giữ nguyên.</p>`,
      explain: "Dữ liệu bị thay đổi làm mất khớp với mã băm đã lưu."
    }),
    rehashed: ({ lastHash, matchesCheckpoint }) => ({
      type: matchesCheckpoint ? "allow" : "deny",
      title: matchesCheckpoint ? "ĐÃ TÍNH LẠI CHUỖI (VẪN KHỚP CHECKPOINT)" : "ĐÃ TÍNH LẠI TOÀN BỘ CHUỖI — LỆCH CHECKPOINT",
      body: `<p>Mã băm cuối mới là ${mono(shortHash(lastHash))} (${matchesCheckpoint ? "khớp" : "khác"} với mốc đối chiếu độc lập).</p>`,
      explain: matchesCheckpoint
        ? "Chuỗi chưa bị sửa nên tính lại vẫn ra đúng checkpoint mới nhất."
        : "Kẻ gian có thể tính lại cả chuỗi nhưng không thể sửa mốc checkpoint lưu tách biệt."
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
    let busy = false;
    const isAfter = () => app.getMode() === "after";

    async function exclusive(task) {
      if (busy) return;
      busy = true;
      try {
        await task();
      } finally {
        busy = false;
      }
    }

    function renderSnapshot(snap) {
      const showHash = isAfter();
      byId("t3InitialCod").value = formatVnd(snap.currentCod);
      byId("t3ChainBody").innerHTML = (snap.chain || [])
        .map((block) =>
          `<tr>
          <td>${esc(block.step)}</td>
          <td>${esc(block.content)}</td>
          <td class="mono">${showHash ? esc(shortHash(block.hash)) : "Không có"}</td>
        </tr>`)
        .join("");

      const box = byId("t3CheckpointBox");
      const hashEl = byId("t3CheckpointHash");
      const badge = byId("t3CheckpointBadge");

      if (!showHash) {
        box.className = "checkpoint-panel";
        hashEl.textContent = "Không có (chế độ trước bảo vệ)";
        badge.className = "status-pill neutral";
        badge.textContent = "Chưa bật";
        return;
      }

      hashEl.textContent = shortHash(snap.checkpoint || "");
      const valid = snap.integrity ? snap.integrity.valid : true;
      if (valid) {
        box.className = "checkpoint-panel match";
        badge.className = "status-pill allow";
        badge.textContent = "Khớp toàn vẹn";
      } else {
        box.className = "checkpoint-panel mismatch";
        badge.className = "status-pill deny";
        badge.textContent = "Lệch checkpoint";
      }
    }

    function updateButtons() {
      const enabled = isAfter();
      ["t3Proposer", "t3Approver", "t3BtnApprove", "t3BtnTamper", "t3BtnRehash", "t3BtnCheckpoint"].forEach((id) => {
        byId(id).disabled = !enabled;
      });
    }

    async function load() {
      const res = await api.get("/api/cod/state");
      if (res.ok) renderSnapshot(res.data);
      updateButtons();
    }

    async function reset() {
      byId("t3Amount").value = "350000";
      byId("t3Proposer").value = "Lan";
      byId("t3Approver").value = "Minh";
      const res = await api.post("/api/cod/reset");
      if (res.ok) renderSnapshot(res.data);
      hideResult(RESULT);
      updateButtons();
    }

    const propose = () => exclusive(async () => {
      const res = await api.post("/api/cod/propose", {
        mode: app.getMode(),
        amountRaw: byId("t3Amount").value,
        proposer: byId("t3Proposer").value
      });
      if (!res.data) return;
      if (res.data.status === "INVALID_AMOUNT") return showMessage(RESULT, MSG.invalidAmount());
      if (res.data.status === "UNCHANGED") return showMessage(RESULT, MSG.unchanged(res.data.amount));
      renderSnapshot(res.data);

      if (res.data.status === "DIRECT_EDIT") {
        return showMessage(RESULT, MSG.directEdit(res.data));
      }

      const outcome = res.data.outcome;
      if (outcome.status === Status.PENDING_EXISTS) return showMessage(RESULT, MSG.pendingExists(outcome));
      if (outcome.status === Status.CHAIN_COMPROMISED) return showMessage(RESULT, MSG.proposeRejected(outcome));
      showMessage(RESULT, MSG.proposed(outcome));
    });

    const approve = () => exclusive(async () => {
      const res = await api.post("/api/cod/approve", { approver: byId("t3Approver").value });
      if (!res.ok) return;
      renderSnapshot(res.data);
      const outcome = res.data.outcome;
      if (outcome.status === Status.NO_PROPOSAL) return showMessage(RESULT, MSG.noProposal());
      if (outcome.status === Status.SELF_APPROVAL_DENIED) return showMessage(RESULT, MSG.selfApprovalDenied(outcome));
      if (outcome.status === Status.CHAIN_COMPROMISED) return showMessage(RESULT, MSG.approveRejected(outcome));
      showMessage(RESULT, MSG.approved(outcome));
    });

    async function tamper() {
      const res = await api.post("/api/cod/tamper", { amountRaw: byId("t3Amount").value });
      if (!res.data) return;
      if (res.data.status === "INVALID_AMOUNT") return showMessage(RESULT, MSG.invalidAmount());
      byId("t3BtnTamper").disabled = true;
      renderSnapshot(res.data);
      showMessage(RESULT, MSG.tampered(res.data.tamperedAmount));
    }

    async function rehash() {
      const res = await api.post("/api/cod/rehash");
      if (!res.ok) return;
      renderSnapshot(res.data);
      showMessage(RESULT, MSG.rehashed(res.data.outcome));
    }

    async function checkCheckpoint() {
      const res = await api.get("/api/cod/verify");
      if (!res.ok) return;
      renderSnapshot(res.data);
      const failure = res.data.integrity;
      const checkpoint = res.data.checkpoint;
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
        reset();
      },
      load,
      reset
    };
  }

  ELog.ui.createTab3 = create;
})(typeof globalThis !== "undefined" ? globalThis : window);
