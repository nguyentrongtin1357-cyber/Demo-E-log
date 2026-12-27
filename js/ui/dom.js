/**
 * @file dom.js
 * Tiện ích giao diện dùng chung: truy cập phần tử, thoát HTML, hiển thị hộp kết quả.
 * Đây là nơi DUY NHẤT trong dự án ghi HTML kết quả ra trang.
 */
(function (root) {
  "use strict";

  const ELog = (root.ELog = root.ELog || {});
  const ui = (ELog.ui = ELog.ui || {});

  const byId = (id) => document.getElementById(id);

  const HTML_ESCAPES = { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" };

  /** Thoát ký tự đặc biệt của HTML cho mọi giá trị động chèn vào chuỗi HTML. */
  const esc = (value) => String(value).replace(/[&<>"']/g, (ch) => HTML_ESCAPES[ch]);

  /** Kiểu hiển thị theo loại kết quả. */
  const RESULT_CLASSES = {
    allow: { box: "allow", status: "status-allow" },
    info: { box: "info", status: "status-info" },
    deny: { box: "deny", status: "status-deny" }
  };

  /**
   * Hiển thị hộp kết quả.
   * @param {string} elId  id hộp kết quả
   * @param {"allow"|"info"|"deny"} type
   * @param {string} title  tiêu đề trạng thái
   * @param {string} detailsHtml  phần chi tiết (đã thoát giá trị động bằng esc)
   * @param {string} explanation  câu giải thích cho người xem
   */
  function showResult(elId, type, title, detailsHtml, explanation) {
    const cls = RESULT_CLASSES[type] || RESULT_CLASSES.deny;
    const box = byId(elId);
    box.hidden = false;
    box.className = "result-box " + cls.box;
    box.innerHTML =
      `<p class="status-line ${cls.status}">${title}</p>` +
      detailsHtml +
      `<p class="explain"><strong>Giải thích:</strong> ${explanation}</p>`;
  }

  /** Hiển thị từ một đối tượng thông điệp {type, title, body, explain}. */
  function showMessage(elId, message) {
    showResult(elId, message.type, message.title, message.body, message.explain);
  }

  function hideResult(elId) {
    const box = byId(elId);
    box.hidden = true;
    box.innerHTML = "";
  }

  /** Danh sách "nhãn: giá trị" dạng <ul class="data-list">. */
  function dataList(rows) {
    const items = rows
      .map(([label, value]) => `<li><strong>${esc(label)}:</strong> ${esc(value)}</li>`)
      .join("");
    return `<ul class="data-list">${items}</ul>`;
  }

  /** Gắn cùng một trình xử lý vào nhiều phần tử/sự kiện. */
  function bindAll(ids, events, handler) {
    ids.forEach((id) => events.forEach((evt) => byId(id).addEventListener(evt, handler)));
  }

  const timeLabel = () => new Date().toLocaleTimeString("vi-VN");
  const nowSeconds = () => Math.floor(Date.now() / 1000);

  ui.dom = { byId, esc, showResult, showMessage, hideResult, dataList, bindAll, timeLabel, nowSeconds };
})(typeof globalThis !== "undefined" ? globalThis : window);
