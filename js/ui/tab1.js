/**
 * @file tab1.js
 * Giao diện kịch bản 1: Lộ địa chỉ và số điện thoại.
 * Mọi quyết định ABAC, Access Log và Rate Limit thực thi phía server (SQLite).
 */
(function (root) {
  "use strict";

  const ELog = root.ELog;
  const { accessPolicy } = ELog.core;
  const { config } = ELog;
  const { byId, esc, showMessage, hideResult, dataList, bindAll } = ELog.ui.dom;
  const { api } = ELog.ui;
  const copy = ELog.ui.copy;

  const RESULT = "t1Result";
  const R = accessPolicy.Reason;

  const FIELD_LABELS = {
    id: "Mã đơn",
    name: "Khách hàng",
    phone: "SĐT thật",
    proxyPhone: "Liên hệ",
    address: "Địa chỉ",
    shipper: "Shipper phụ trách",
    ward: "Khu vực"
  };

  const DECISION_LABELS = {
    allow: "Cho phép",
    partial: "Một phần",
    deny: "Từ chối"
  };

  const visibleRows = (orderView, fields) =>
    dataList(fields.map((f) => [FIELD_LABELS[f], orderView[f] ?? ""]));

  const PROTECTED_MESSAGES = {
    [R.NOT_ASSIGNED]: ({ orderView, requester }) => ({
      type: "deny",
      title: "TỪ CHỐI TRUY CẬP",
      body: `<p>Đơn ${esc(orderView.id)} chỉ cấp quyền cho ${esc(orderView.shipper)}, không cấp cho ${esc(requester)}.</p>`,
      explain: "Chỉ đúng shipper được phân công mới có quyền xem thông tin giao nhận của đơn hàng (kiểm tra phía server)."
    }),
    [R.WRONG_STATUS]: ({ status }) => ({
      type: "deny",
      title: "TỪ CHỐI HIỂN THỊ ĐỊA CHỈ",
      body: `<p>Trạng thái hiện tại là "${esc(status)}", không phải "${esc(config.DELIVERING_STATUS)}".</p>`,
      explain: "Địa chỉ chỉ được mở khi đơn đang ở trạng thái giao hàng để tránh lộ thông tin trước hoặc sau ca giao."
    }),
    [R.INVALID_LOCATION]: () => ({
      type: "deny",
      title: "TỪ CHỐI HIỂN THỊ ĐỊA CHỈ",
      body: "<p>Khoảng cách không hợp lệ (trống hoặc nhỏ hơn 0 m).</p>",
      explain: `Shipper chỉ thấy địa chỉ chi tiết khi có vị trí hợp lệ trong phạm vi ${config.ACCESS_RADIUS_M} m quanh điểm giao.`
    }),
    [R.TOO_FAR]: ({ orderView, distanceM }) => ({
      type: "info",
      title: "CHỈ HIỆN KHU VỰC CHUNG (ẨN ĐỊA CHỈ CHI TIẾT)",
      body: dataList([
        [FIELD_LABELS.id, orderView.id],
        [FIELD_LABELS.ward, orderView.ward],
        ["Khoảng cách hiện tại", `${distanceM} m (vượt ${config.ACCESS_RADIUS_M} m)`]
      ]),
      explain: `Khi shipper còn ở xa hơn ${config.ACCESS_RADIUS_M} m, server chỉ trả về phường/quận để điều hướng và ẩn số nhà, tên, SĐT.`
    }),
    [R.RATE_LIMITED]: () => ({
      type: "deny",
      title: `TẠM KHÓA TRUY VẤN (SAI QUYỀN ${config.MAX_DENIED_ATTEMPTS} LẦN LIÊN TIẾP)`,
      body: "<p>Server phát hiện nhiều lần truy vấn không hợp lệ liên tiếp và trả mã HTTP 429 để chống dò quét mã đơn.</p>",
      explain: "Giới hạn tốc độ được lưu trong SQLite nên tải lại trang vẫn giữ trạng thái khóa. Bấm 'Làm lại' để đặt lại."
    }),
    [R.OK]: ({ orderView, verdict }) => ({
      type: "allow",
      title: "CHO PHÉP XEM ĐỊA CHỈ GIAO HÀNG",
      body: visibleRows(orderView, verdict.visibleFields),
      explain: `Đúng shipper, đúng trạng thái đang giao và trong bán kính ${config.ACCESS_RADIUS_M} m; SĐT thật được che bằng số trung gian.`
    })
  };

  const legacyMessage = ({ orderView, verdict }) => ({
    type: "deny",
    title: "LỘ TOÀN BỘ THÔNG TIN KHÁCH HÀNG",
    body: visibleRows(orderView, verdict.visibleFields),
    explain: "Hệ thống không kiểm tra người xem, trạng thái đơn hay khoảng cách nên ai biết mã đơn cũng xem được hết."
  });

  function create(app) {
    function renderLog(state) {
      const tbody = byId("t1LogBody");
      const badge = byId("t1RateBadge");
      const logs = state.logs || [];
      const denials = state.consecutiveDenials || 0;
      const max = state.maxDeniedAttempts || config.MAX_DENIED_ATTEMPTS;

      if (app.getMode() === "before") {
        badge.className = "status-pill deny";
        badge.textContent = "Không giới hạn truy vấn";
      } else if (state.rateLimited) {
        badge.className = "status-pill deny";
        badge.textContent = `Đã tạm khóa (${denials}/${max})`;
      } else if (denials > 0) {
        badge.className = "status-pill info";
        badge.textContent = `Từ chối liên tiếp: ${denials}/${max}`;
      } else {
        badge.className = "status-pill allow";
        badge.textContent = `Bình thường (0/${max})`;
      }

      if (logs.length === 0) {
        tbody.innerHTML = '<tr><td colspan="5" class="log-empty">Chưa có truy vấn nào trong cơ sở dữ liệu.</td></tr>';
        return;
      }

      tbody.innerHTML = logs
        .map((entry) => {
          const pillCls = entry.decision === "allow" ? "allow" : entry.decision === "partial" ? "info" : "deny";
          const label = entry.legacy ? "Lộ dữ liệu" : DECISION_LABELS[entry.decision];
          return `<tr>
            <td class="mono">${esc(entry.time)}</td>
            <td>${esc(entry.requester)}</td>
            <td class="mono">${esc(entry.orderId)}</td>
            <td><span class="status-pill ${pillCls}">${esc(label)}</span></td>
            <td class="mono">${esc(entry.code)}</td>
          </tr>`;
        })
        .join("");
    }

    async function load() {
      const res = await api.get("/api/access/logs");
      if (res.ok) renderLog(res.data);
    }

    async function check() {
      const payload = {
        mode: app.getMode(),
        orderId: byId("t1Order").value,
        requester: byId("t1Shipper").value,
        status: byId("t1Status").value,
        distanceRaw: byId("t1Distance").value
      };
      const res = await api.post("/api/access/check", payload);
      if (!res.data || !res.data.verdict) return;
      renderLog(res.data);
      const { verdict, orderView, distanceM } = res.data;
      if (app.getMode() === "before") {
        showMessage(RESULT, legacyMessage({ orderView, verdict }));
        return;
      }
      showMessage(RESULT, PROTECTED_MESSAGES[verdict.code]({ ...payload, orderView, verdict, distanceM }));
    }

    async function reset() {
      byId("t1Order").value = "10231";
      byId("t1Shipper").value = "Shipper A";
      byId("t1Status").value = config.DELIVERING_STATUS;
      byId("t1Distance").value = "300";
      const res = await api.post("/api/access/reset");
      if (res.ok) renderLog(res.data);
      hideResult(RESULT);
    }

    return {
      bind() {
        bindAll(["t1Order", "t1Shipper", "t1Status", "t1Distance"], ["input", "change"], () => hideResult(RESULT));
        byId("t1BtnCheck").addEventListener("click", check);
        byId("t1BtnReset").addEventListener("click", reset);
      },
      applyMode(mode) {
        byId("tab1Desc").textContent = copy.descriptions.tab1[mode];
      },
      load,
      reset
    };
  }

  ELog.ui.createTab1 = create;
})(typeof globalThis !== "undefined" ? globalThis : window);
