/**
 * @file tab4.js
 * Giao diện kịch bản 4: Link tra cứu đơn hàng.
 * Việc ký và kiểm tra link do core.signedLink đảm nhiệm.
 */
(function (root) {
  "use strict";

  const ELog = root.ELog;
  const { signedLink, format } = ELog.core;
  const { ORDERS, otherOrderId } = ELog.data;
  const { config } = ELog;
  const { byId, esc, showMessage, hideResult, dataList, nowSeconds } = ELog.ui.dom;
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
      body: `<p>UUID trong link đã bị sửa nên không khớp với chữ ký ${mono(format.shortHash(link.sig))}</p>`,
      explain: "Chữ ký HMAC-SHA256 phát hiện ngay mọi thay đổi trên tham số link."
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
      explain: "Link dùng UUID + chữ ký HMAC-SHA256 hợp lệ và chỉ hiện trạng thái đơn, không lộ tên, SĐT hay địa chỉ."
    }),
    fastForwarded: ({ link }) => ({
      type: "info",
      title: "ĐÃ TUA THỜI GIAN QUÁ HẠN",
      body: `<p>Thời gian giả lập đã vượt quá hạn ${mono(`exp=${link.exp}`)}. Hãy bấm <strong>Mở link</strong> để kiểm tra.</p>`,
      explain: "Mô phỏng trường hợp người dùng mở lại link sau khi thời hạn sử dụng đã kết thúc."
    })
  };

  function create(app) {
    /** state.link là link do máy chủ phát hành; state.tampered mô phỏng người dùng sửa mã đơn. */
    let state = null;

    const targetOrder = () =>
      ORDERS[state.tampered ? otherOrderId(state.orderId) : state.orderId];

    function renderLink() {
      const order = targetOrder();
      byId("t4LinkPreview").value = app.getMode() === "before"
        ? `https://${config.TRUSTED_DOMAIN}/tracuu?don=${order.id}`
        : `https://${config.TRUSTED_DOMAIN}/tracuu?token=${order.uuid}&exp=${state.link.exp}&sig=${format.shortHash(state.link.sig)}`;
    }

    /** reset(true) đưa ô chọn đơn về mặc định; reset() giữ đơn đang chọn. */
    async function reset(toDefaults) {
      if (toDefaults === true) byId("t4Order").value = DEFAULT_ORDER;
      const orderId = byId("t4Order").value;
      const now = nowSeconds();
      const link = await signedLink.issue(ORDERS[orderId].uuid, now, config.LINK_TTL_SECONDS, config.DEMO_HMAC_SECRET);
      state = { orderId, link, simulatedNow: now, tampered: false };
      renderLink();
      hideResult(RESULT);
    }

    function tamper() {
      state.tampered = true;
      renderLink();
      hideResult(RESULT);
    }

    function fastForward() {
      state.simulatedNow = state.link.exp + config.EXPIRE_FAST_FORWARD_SECONDS;
      renderLink();
      showMessage(RESULT, MSG.fastForwarded(state));
    }

    async function open() {
      const order = targetOrder();
      if (app.getMode() === "before") return showMessage(RESULT, MSG.legacyOpen({ order }));

      // Link người dùng thực sự gửi lên: uuid có thể đã bị sửa, chữ ký và hạn giữ nguyên.
      const presented = { ...state.link, uuid: order.uuid };
      const effectiveNow = Math.max(nowSeconds(), state.simulatedNow);
      const verdict = await signedLink.verify(presented, effectiveNow, config.DEMO_HMAC_SECRET);

      if (verdict.code === signedLink.Result.BAD_SIGNATURE) return showMessage(RESULT, MSG.badSignature({ link: presented }));
      if (verdict.code === signedLink.Result.EXPIRED) return showMessage(RESULT, MSG.expired({ link: presented }));
      showMessage(RESULT, MSG.statusOnly({ order }));
    }

    return {
      bind() {
        byId("t4Order").addEventListener("change", () => reset());
        byId("t4BtnTamper").addEventListener("click", tamper);
        byId("t4BtnExpire").addEventListener("click", fastForward);
        byId("t4BtnOpen").addEventListener("click", open);
        byId("t4BtnReset").addEventListener("click", () => reset());
      },
      applyMode(mode) {
        byId("tab4Desc").textContent = copy.descriptions.tab4[mode];
        byId("t4BtnExpire").disabled = mode === "before";
      },
      reset
    };
  }

  ELog.ui.createTab4 = create;
})(typeof globalThis !== "undefined" ? globalThis : window);
