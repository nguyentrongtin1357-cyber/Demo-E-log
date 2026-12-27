/**
 * @file copy.js
 * Toàn bộ văn bản mô tả hiển thị theo chế độ "Trước/Sau khi bảo vệ".
 * Tách khỏi logic để sửa câu chữ mà không đụng mã.
 */
(function (root) {
  "use strict";

  const ELog = (root.ELog = root.ELog || {});
  const ui = (ELog.ui = ELog.ui || {});

  ui.copy = Object.freeze({
    descriptions: Object.freeze({
      tab1: Object.freeze({
        before: "Trước khi bảo vệ: chỉ cần biết mã đơn là xem được toàn bộ tên, số điện thoại thật và địa chỉ.",
        after: "Sau khi bảo vệ: chỉ đúng shipper phụ trách, đơn đang giao và trong bán kính 500 m mới thấy địa chỉ; số điện thoại thật được thay bằng số trung gian."
      }),
      tab2: Object.freeze({
        before: "Trước khi bảo vệ: trang giả lấy mật khẩu và OTP, kẻ gian đăng nhập và đổi tài khoản nhận tiền ngay.",
        after: "Sau khi bảo vệ: passkey khóa theo tên miền thật giaohang.example; đổi tài khoản nhận tiền phải chờ duyệt 24 giờ."
      }),
      tab3: Object.freeze({
        before: "Trước khi bảo vệ: một người có thể tự sửa COD mà không cần duyệt chéo hay chuỗi băm kiểm toán.",
        after: "Sau khi bảo vệ: tách người đề xuất (Lan) và người duyệt (chặn tự duyệt), mỗi bước nối vào hash chain SHA-256 và đối chiếu với checkpoint độc lập."
      }),
      tab4: Object.freeze({
        before: "Trước khi bảo vệ: link tra cứu chỉ chứa mã đơn, sửa mã đơn là xem được đơn của người khác.",
        after: "Sau khi bảo vệ: link có chữ ký HMAC-SHA256, hỗ trợ thu hồi và có thời hạn; trang tra cứu chỉ hiện trạng thái đơn."
      })
    }),
    proposeButton: Object.freeze({ before: "Sửa COD", after: "Lan đề xuất sửa COD" })
  });
})(typeof globalThis !== "undefined" ? globalThis : window);
