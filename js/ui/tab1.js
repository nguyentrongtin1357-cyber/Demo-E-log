/**
 * @file tab1.js
 * Giao diện kịch bản 1: Lộ địa chỉ và số điện thoại.
 * Quyết định truy cập do core.accessPolicy đưa ra; tại đây chỉ đọc form và hiển thị.
 */
(function (root) {
  "use strict";

  const ELog = root.ELog;
  const { accessPolicy } = ELog.core;
  const { ORDERS } = ELog.data;
  const { config } = ELog;
  const { byId, esc, showMessage, hideResult, dataList, bindAll } = ELog.ui.dom;
  const copy = ELog.ui.copy;

  const RESULT = "t1Result";
  const R = accessPolicy.Reason;

  /** Nhãn hiển thị cho từng trường dữ liệu của đơn. */
  const FIELD_LABELS = {
    id: "Mã đơn",
    name: "Khách hàng",
    phone: "SĐT thật",
    proxyPhone: "Liên hệ",
    address: "Địa chỉ",
    shipper: "Shipper phụ trách",
    ward: "Khu vực"
  };

  /** Danh sách các trường mà chính sách cho phép nhìn thấy, theo đúng thứ tự. */
  const visibleRows = (order, fields) => dataList(fields.map((f) => [FIELD_LABELS[f], order[f]]));

  /** Bảng thông điệp theo mã lý do (sau khi bảo vệ). */
  const PROTECTED_MESSAGES = {
    [R.NOT_ASSIGNED]: ({ order, requester }) => ({
      type: "deny",
      title: "TỪ CHỐI TRUY CẬP",
      body: `<p>Đơn ${esc(order.id)} chỉ cấp quyền cho ${esc(order.shipper)}, không cấp cho ${esc(requester)}.</p>`,
      explain: "Chỉ đúng shipper được phân công mới có quyền xem thông tin giao nhận của đơn hàng."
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
    [R.TOO_FAR]: ({ order, distanceM }) => ({
      type: "info",
      title: "CHỈ HIỆN KHU VỰC CHUNG (ẨN ĐỊA CHỈ CHI TIẾT)",
      body: dataList([
        [FIELD_LABELS.id, order.id],
        [FIELD_LABELS.ward, order.ward],
        ["Khoảng cách hiện tại", `${distanceM} m (vượt ${config.ACCESS_RADIUS_M} m)`]
      ]),
      explain: `Khi shipper còn ở xa hơn ${config.ACCESS_RADIUS_M} m, hệ thống chỉ hiện phường/quận để điều hướng và ẩn số nhà, tên, SĐT.`
    }),
    [R.OK]: ({ order, verdict }) => ({
      type: "allow",
      title: "CHO PHÉP XEM ĐỊA CHỈ GIAO HÀNG",
      body: visibleRows(order, verdict.visibleFields),
      explain: `Đúng shipper, đúng trạng thái đang giao và trong bán kính ${config.ACCESS_RADIUS_M} m; số điện thoại thật được che bằng số trung gian.`
    })
  };

  /** Thông điệp khi hệ thống chưa bảo vệ. */
  const legacyMessage = ({ order, verdict }) => ({
    type: "deny",
    title: "LỘ TOÀN BỘ THÔNG TIN KHÁCH HÀNG",
    body: visibleRows(order, verdict.visibleFields),
    explain: "Hệ thống không kiểm tra người xem, trạng thái đơn hay khoảng cách nên ai biết mã đơn cũng xem được hết."
  });

  function create(app) {
    function readForm() {
      return {
        order: ORDERS[byId("t1Order").value],
        requester: byId("t1Shipper").value,
        status: byId("t1Status").value,
        distanceM: accessPolicy.parseDistance(byId("t1Distance").value)
      };
    }

    function check() {
      const ctx = readForm();
      if (app.getMode() === "before") {
        const verdict = accessPolicy.decideLegacyAccess(ctx);
        showMessage(RESULT, legacyMessage({ ...ctx, verdict }));
        return;
      }
      const verdict = accessPolicy.decideAddressAccess(ctx);
      showMessage(RESULT, PROTECTED_MESSAGES[verdict.code]({ ...ctx, verdict }));
    }

    function reset() {
      byId("t1Order").value = "10231";
      byId("t1Shipper").value = "Shipper A";
      byId("t1Status").value = config.DELIVERING_STATUS;
      byId("t1Distance").value = "300";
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
      reset
    };
  }

  ELog.ui.createTab1 = create;
})(typeof globalThis !== "undefined" ? globalThis : window);
