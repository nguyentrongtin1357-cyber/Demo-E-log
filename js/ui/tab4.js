/**
 * @file tab4.js
 * Giao diện kịch bản 4: Link tra cứu đơn hàng.
 * Ký HMAC-SHA256, xác minh chữ ký và danh sách thu hồi đều chạy trên server (SQLite);
 * khóa bí mật HMAC không bao giờ gửi xuống trình duyệt.
 */
(function (root) {
  "use strict";

  const ELog = root.ELog;
  const { signedLink, format } = ELog.core;
  const { ORDERS, otherOrderId } = ELog.data;
  const { config } = ELog;
  const { byId, esc, showMessage, hideResult, dataList, nowSeconds } = ELog.ui.dom;
  const { api } = ELog.ui;
  const copy = ELog.ui.copy;

  const RESULT = "t4Result";
  const mono = (text) => `<span class="mono">${esc(text)}</span>`;
  const DEFAULT_ORDER = "10231";

  const MSG = {
    legacyOpen: ({ order }) => ({
      type: "deny",
      title: "MỞ LINK THÀNH CÔNG (LỘ THÔNG TIN KHÁCH HÀNG)",
      body: dataList([
        ["Mã đơn", order.id],
        ["Khách hàng", order.name],
        ["SĐT", order.phone],
        ["Địa chỉ", order.address],
        ["Trạng thái", order.statusText]
      ]),
      explain: "Link không có chữ ký và không hết hạn nên chỉ cần đổi mã đơn là xem được toàn bộ thông tin người khác."
    }),
    badSignature: ({ link }) => ({
      type: "deny",
      title: "TỪ CHỐI: CHỮ KÝ HMAC-SHA256 KHÔNG HỢP LỆ",
      body: `<p>Server xác minh thất bại: UUID trong link đã bị sửa nên không khớp chữ ký ${mono(format.shortHash(link.sig))}.</p>`,
      explain: "Khóa bí mật HMAC chỉ nằm trên server; mọi chỉnh sửa tham số trên client đều bị phát hiện."
    }),
    revoked: ({ link }) => ({
      type: "deny",
      title: "TỪ CHỐI: LINK ĐÃ BỊ THU HỒI (SQLITE)",
      body: `<p>Chữ ký ${mono(format.shortHash(link.sig))} hợp lệ nhưng nằm trong bảng <code>revoked_links</code>.</p>`,
      explain: "Khi khách lỡ chia sẻ link ra ngoài, server thu hồi bền vững ngay trước khi link tự hết hạn."
    }),
    expired: ({ link }) => ({
      type: "deny",
      title: "TỪ CHỐI: LINK ĐÃ HẾT HẠN",
      body: `<p>Chữ ký hợp lệ nhưng thời gian hiện tại đã vượt quá hạn ${mono(`exp=${link.exp}`)}.</p>`,
      explain: "Giới hạn thời gian sử dụng giúp link cũ không thể bị lạm dụng về sau."
    }),
    statusOnly: ({ order }) => ({
      type: "allow",
      title: "TRẠNG THÁI ĐƠN HÀNG (ẨN THÔNG TIN NHẠY CẢM)",
      body: dataList([
        ["Mã đơn", order.id],
        ["Trạng thái", order.statusText]
      ]),
      explain: "Server xác minh UUID + chữ ký HMAC-SHA256 hợp lệ và chỉ trả về trạng thái đơn, không lộ tên, SĐT hay địa chỉ."
    }),
    fastForwarded: ({ link }) => ({
      type: "info",
      title: "ĐÃ TUA THỜI GIAN QUÁ HẠN",
      body: `<p>Thời gian giả lập đã vượt quá hạn ${mono(`exp=${link.exp}`)}. Hãy bấm <strong>Mở link tra cứu</strong> để kiểm tra.</p>`,
      explain: "Mô phỏng trường hợp người dùng mở lại link sau khi thời hạn sử dụng đã kết thúc."
    }),
    revokedNotice: ({ link }) => ({
      type: "info",
      title: "ĐÃ THU HỒI LINK TRÊN SERVER",
      body: `<p>Chữ ký ${mono(format.shortHash(link.sig))} đã được lưu vào bảng <code>revoked_links</code> (SQLite). Hãy bấm <strong>Mở link tra cứu</strong> để kiểm tra.</p>`,
      explain: "Tải lại trang vẫn giữ trạng thái thu hồi của link này."
    })
  };

  function create(app) {
    let state = null;

    const targetOrder = () =>
      ORDERS[state.tampered ? otherOrderId(state.orderId) : state.orderId];

    const isExpired = () => Math.max(nowSeconds(), state.simulatedNow) > state.link.exp;

    function renderParams() {
      const container = byId("t4ParamsView");
      if (!state || app.getMode() === "before") {
        container.hidden = true;
        container.innerHTML = "";
        return;
      }

      const order = targetOrder();
      const expired = isExpired();
      const revoked = Boolean(state.revoked);

      container.hidden = false;
      container.innerHTML = [
        `<div class="param-chip${state.tampered ? " changed" : ""}">
          <span class="param-key">token</span>
          <span class="param-val mono">${esc(order.uuid)}</span>
          <span class="param-note${state.tampered ? "" : " ok"}">${state.tampered ? "Đã sửa khác bản gốc" : "Khớp bản gốc"}</span>
        </div>`,
        `<div class="param-chip${expired ? " changed" : ""}">
          <span class="param-key">exp</span>
          <span class="param-val mono">${esc(state.link.exp)}</span>
          <span class="param-note${expired ? "" : " ok"}">${expired ? "Đã quá hạn" : "Còn hạn"}</span>
        </div>`,
        `<div class="param-chip${revoked || state.tampered ? " changed" : ""}">
          <span class="param-key">sig</span>
          <span class="param-val mono">${esc(format.shortHash(state.link.sig))}</span>
          <span class="param-note${revoked || state.tampered ? "" : " ok"}">${revoked ? "Đã thu hồi" : state.tampered ? "Không khớp token" : "Hợp lệ"}</span>
        </div>`
      ].join("");
    }

    function renderLink() {
      if (!state) return;
      const order = targetOrder();
      byId("t4LinkPreview").value = app.getMode() === "before"
        ? `https://${config.TRUSTED_DOMAIN}/tracuu?don=${order.id}`
        : `https://${config.TRUSTED_DOMAIN}/tracuu?token=${order.uuid}&exp=${state.link.exp}&sig=${format.shortHash(state.link.sig)}`;
      byId("t4BtnRevoke").disabled = app.getMode() === "before" || Boolean(state.revoked);
      renderParams();
    }

    async function load() {
      const orderId = byId("t4Order").value;
      const res = await api.get(`/api/links/current?orderId=${encodeURIComponent(orderId)}`);
      if (!res.ok) return;
      state = {
        orderId: res.data.orderId,
        link: res.data.link,
        revoked: Boolean(res.data.revoked),
        simulatedNow: nowSeconds(),
        tampered: false
      };
      renderLink();
    }

    async function reset(toDefaults) {
      if (toDefaults === true) byId("t4Order").value = DEFAULT_ORDER;
      const orderId = byId("t4Order").value;
      const res = await api.post("/api/links/issue", { orderId });
      if (!res.ok) return;
      state = {
        orderId: res.data.orderId,
        link: res.data.link,
        revoked: false,
        simulatedNow: nowSeconds(),
        tampered: false
      };
      renderLink();
      hideResult(RESULT);
    }

    function tamper() {
      if (!state) return;
      state.tampered = true;
      renderLink();
      hideResult(RESULT);
    }

    async function revokeLink() {
      if (!state) return;
      const res = await api.post("/api/links/revoke", { sig: state.link.sig });
      if (!res.ok) return;
      state.revoked = true;
      renderLink();
      showMessage(RESULT, MSG.revokedNotice(state));
    }

    function fastForward() {
      if (!state) return;
      state.simulatedNow = state.link.exp + config.EXPIRE_FAST_FORWARD_SECONDS;
      renderLink();
      showMessage(RESULT, MSG.fastForwarded(state));
    }

    async function open() {
      if (!state) return;
      const order = targetOrder();
      const res = await api.post("/api/links/verify", {
        mode: app.getMode(),
        orderId: state.orderId,
        tampered: state.tampered,
        presentedUuid: order.uuid,
        exp: state.link.exp,
        sig: state.link.sig,
        simulatedNow: state.simulatedNow
      });
      if (!res.ok) return;
      if (res.data.legacy) return showMessage(RESULT, MSG.legacyOpen({ order: res.data.order }));

      const { verdict } = res.data;
      if (verdict.code === signedLink.Result.BAD_SIGNATURE) return showMessage(RESULT, MSG.badSignature({ link: state.link }));
      if (verdict.code === signedLink.Result.REVOKED) return showMessage(RESULT, MSG.revoked({ link: state.link }));
      if (verdict.code === signedLink.Result.EXPIRED) return showMessage(RESULT, MSG.expired({ link: state.link }));
      showMessage(RESULT, MSG.statusOnly({ order: res.data.order }));
    }

    return {
      bind() {
        byId("t4Order").addEventListener("change", () => load());
        byId("t4BtnTamper").addEventListener("click", tamper);
        byId("t4BtnRevoke").addEventListener("click", revokeLink);
        byId("t4BtnExpire").addEventListener("click", fastForward);
        byId("t4BtnOpen").addEventListener("click", open);
        byId("t4BtnReset").addEventListener("click", () => reset());
      },
      applyMode(mode) {
        byId("tab4Desc").textContent = copy.descriptions.tab4[mode];
        byId("t4BtnExpire").disabled = mode === "before";
        renderLink();
      },
      load,
      reset
    };
  }

  ELog.ui.createTab4 = create;
})(typeof globalThis !== "undefined" ? globalThis : window);
