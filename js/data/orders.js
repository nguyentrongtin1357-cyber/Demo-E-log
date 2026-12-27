/**
 * @file orders.js
 * Dữ liệu GIẢ phục vụ mô phỏng. Không chứa thông tin của người thật.
 */
(function (root) {
  "use strict";

  const ELog = (root.ELog = root.ELog || {});
  ELog.data = ELog.data || {};

  const ORDERS = Object.freeze({
    "10231": Object.freeze({
      id: "10231",
      uuid: "9b1deb4d-3b7d-4bad-9bdd-2b0d7b3dcb6d",
      name: "Nguyễn Văn A",
      phone: "0901234123",
      proxyPhone: "1900-0001 (số trung gian)",
      address: "12 Đường Mẫu, Phường 1",
      ward: "Phường 1",
      shipper: "Shipper A",
      statusText: "Đang giao hàng"
    }),
    "10232": Object.freeze({
      id: "10232",
      uuid: "10ba038e-48da-487b-96e8-8d3b99b6d1a8",
      name: "Trần Thị B",
      phone: "0912345456",
      proxyPhone: "1900-0002 (số trung gian)",
      address: "34 Đường Thử, Phường 2",
      ward: "Phường 2",
      shipper: "Shipper B",
      statusText: "Đang giao hàng"
    })
  });

  /** Trả về mã của "đơn còn lại" (dùng khi mô phỏng sửa mã đơn trong link). */
  function otherOrderId(orderId) {
    return Object.keys(ORDERS).find((id) => id !== orderId);
  }

  ELog.data.ORDERS = ORDERS;
  ELog.data.otherOrderId = otherOrderId;

  if (typeof module !== "undefined" && module.exports) {
    module.exports = { ORDERS, otherOrderId };
  }
})(typeof globalThis !== "undefined" ? globalThis : window);
