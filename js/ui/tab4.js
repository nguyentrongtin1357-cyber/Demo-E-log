/**
 * @file tab4.js
 * Giao diện kịch bản 4: Link tra cứu đơn hàng.
 * Cho phép cả bấm "Thử sửa link" (1 chạm) lẫn tự sửa trực tiếp token/exp.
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
      body: `<p>Tham số <strong>token</strong> hoặc <strong>exp</strong> đã bị thay đổi nên không khớp chữ ký ${mono(format.shortHash(link.sig))}.</p>`,
      explain: "Khóa bí mật chỉ nằm trên máy chủ; mọi chỉnh sửa tham số trên đường dẫn đều bị phát hiện."
    }),
    revoked: ({ link }) => ({
      type: "deny",
      title: "TỪ CHỐI: LINK ĐÃ BỊ THU HỒI",
      body: `<p>Chữ ký ${mono(format.shortHash(link.sig))} hợp lệ nhưng đã nằm trong danh sách thu hồi.</p>`,
      explain: "Khi khách lỡ chia sẻ link ra ngoài, hệ thống thu hồi ngay trước khi link tự hết hạn."
    }),
    expired: ({ exp }) => ({
      type: "deny",
      title: "TỪ CHỐI: LINK ĐÃ HẾT HẠN",
      body: `<p>Chữ ký hợp lệ nhưng thời gian hiện tại đã vượt quá hạn ${mono(`exp=${exp}`)}.</p>`,
      explain: "Giới hạn thời gian sử dụng giúp link cũ không thể bị lạm dụng về sau."
    }),
    statusOnly: ({ order }) => ({
      type: "allow",
      title: "TRẠNG THÁI ĐƠN HÀNG (ẨN THÔNG TIN NHẠY CẢM)",
      body: dataList([
        ["Mã đơn", order.id],
        ["Trạng thái", order.statusText]
      ]),
      explain: "Chữ ký HMAC-SHA256 hợp lệ và còn hạn; trang tra cứu chỉ hiện trạng thái đơn, không lộ tên, SĐT hay địa chỉ."
    }),
    fastForwarded: ({ exp }) => ({
      type: "info",
      title: "ĐÃ TUA THỜI GIAN QUÁ HẠN",
      body: `<p>Thời gian giả lập đã vượt quá hạn ${mono(`exp=${exp}`)}. Hãy bấm <strong>Mở link tra cứu</strong> để kiểm tra.</p>`,
      explain: "Mô phỏng trường hợp người dùng mở lại link sau khi thời hạn sử dụng đã kết thúc."
    }),
    revokedNotice: ({ link }) => ({
      type: "info",
      title: "ĐÃ THU HỒI LINK",
      body: `<p>Đường dẫn mang chữ ký ${mono(format.shortHash(link.sig))} đã bị vô hiệu hóa. Hãy bấm <strong>Mở link tra cứu</strong> để kiểm tra.</p>`,
      explain: "Trạng thái thu hồi được lưu bền vững ngay cả khi tải lại trang."
    })
  };

  function create(app) {
    let state = null;

    const getPresentedUuid = () => byId("t4TokenInput").value.trim() || state.link.uuid;
    const getPresentedExp = () => {
      const raw = Number(byId("t4ExpInput").value);
      return Number.isFinite(raw) ? raw : state.link.exp;
    };
    const isTokenChanged = () => getPresentedUuid() !== state.link.uuid;
    const isExpChanged = () => getPresentedExp() !== state.link.exp;
    const isExpired = () => Math.max(nowSeconds(), state.simulatedNow) > getPresentedExp();

    function syncInputsFromState() {
      if (!state) return;
      byId("t4TokenInput").value = state.link.uuid;
      byId("t4ExpInput").value = String(state.link.exp);
    }

    function renderParams() {
      const container = byId("t4ParamsView");
      const manualFields = byId("t4ManualFields");
      const isAfter = app.getMode() === "after";
      manualFields.hidden = !state || !isAfter;
      if (!state || !isAfter) {
        container.hidden = true;
        container.innerHTML = "";
        return;
      }

      const tokenChanged = isTokenChanged();
      const expChanged = isExpChanged();
      const expired = isExpired();
      const revoked = Boolean(state.revoked);
      const sigInvalid = tokenChanged || expChanged;

      container.hidden = false;
      container.innerHTML = [
        `<div class="param-chip${tokenChanged ? " changed" : ""}">
          <span class="param-key">token</span>
          <span class="param-val mono">${esc(getPresentedUuid())}</span>
          <span class="param-note${tokenChanged ? "" : " ok"}">${tokenChanged ? "Đã sửa khác bản gốc" : "Khớp bản gốc"}</span>
        </div>`,
        `<div class="param-chip${expChanged || expired ? " changed" : ""}">
          <span class="param-key">exp</span>
          <span class="param-val mono">${esc(getPresentedExp())}</span>
          <span class="param-note${expChanged || expired ? "" : " ok"}">${expChanged ? "Đã sửa khác bản gốc" : expired ? "Đã quá hạn" : "Còn hạn"}</span>
        </div>`,
        `<div class="param-chip${revoked || sigInvalid ? " changed" : ""}">
          <span class="param-key">sig</span>
          <span class="param-val mono">${esc(format.shortHash(state.link.sig))}</span>
          <span class="param-note${revoked || sigInvalid ? "" : " ok"}">${revoked ? "Đã thu hồi" : sigInvalid ? "Không khớp tham số" : "Hợp lệ"}</span>
        </div>`
      ].join("");
    }

    function renderLink() {
      if (!state) return;
      const isAfter = app.getMode() === "after";
      const previewOrderId = state.tampered ? otherOrderId(state.orderId) : state.orderId;
      byId("t4LinkPreview").value = isAfter
        ? `https://${config.TRUSTED_DOMAIN}/tracuu?token=${getPresentedUuid()}&exp=${getPresentedExp()}&sig=${format.shortHash(state.link.sig)}`
        : `https://${config.TRUSTED_DOMAIN}/tracuu?don=${previewOrderId}`;
      byId("t4BtnRevoke").disabled = !isAfter || Boolean(state.revoked);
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
      syncInputsFromState();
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
      syncInputsFromState();
      renderLink();
      hideResult(RESULT);
    }

    function tamper() {
      if (!state) return;
      state.tampered = true;
      byId("t4TokenInput").value = ORDERS[otherOrderId(state.orderId)].uuid;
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
      const currentExp = getPresentedExp();
      state.simulatedNow = currentExp + config.EXPIRE_FAST_FORWARD_SECONDS;
      renderLink();
      showMessage(RESULT, MSG.fastForwarded({ exp: currentExp }));
    }

    async function open() {
      if (!state) return;
      const presentedUuid = getPresentedUuid();
      const presentedExp = getPresentedExp();
      const res = await api.post("/api/links/verify", {
        mode: app.getMode(),
        orderId: state.orderId,
        tampered: state.tampered,
        presentedUuid,
        exp: presentedExp,
        sig: state.link.sig,
        simulatedNow: state.simulatedNow
      });
      if (!res.ok) return;
      if (res.data.legacy) return showMessage(RESULT, MSG.legacyOpen({ order: res.data.order }));

      const { verdict } = res.data;
      if (verdict.code === signedLink.Result.BAD_SIGNATURE) return showMessage(RESULT, MSG.badSignature({ link: state.link }));
      if (verdict.code === signedLink.Result.REVOKED) return showMessage(RESULT, MSG.revoked({ link: state.link }));
      if (verdict.code === signedLink.Result.EXPIRED) return showMessage(RESULT, MSG.expired({ exp: presentedExp }));
      showMessage(RESULT, MSG.statusOnly({ order: res.data.order }));
    }

    return {
      bind() {
        byId("t4Order").addEventListener("change", () => load());
        byId("t4TokenInput").addEventListener("input", () => {
          if (state) {
            state.tampered = getPresentedUuid() !== state.link.uuid;
            renderLink();
          }
          hideResult(RESULT);
        });
        byId("t4ExpInput").addEventListener("input", () => {
          renderLink();
          hideResult(RESULT);
        });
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
