/**
 * @file config.js
 * Hằng số cấu hình của demo. Gom về một chỗ để không còn "số ma thuật" rải rác
 * trong logic hay giao diện.
 */
(function (root) {
  "use strict";

  const ELog = (root.ELog = root.ELog || {});

  ELog.config = Object.freeze({
    /** Bán kính (m) quanh điểm giao mà shipper mới thấy địa chỉ chi tiết. */
    ACCESS_RADIUS_M: 500,
    /** Trạng thái đơn duy nhất cho phép mở địa chỉ. */
    DELIVERING_STATUS: "Đang giao",

    /** Tên miền thật và tên miền giả mạo dùng trong kịch bản phishing. */
    TRUSTED_DOMAIN: "giaohang.example",
    PHISHING_DOMAIN: "giaohang-xacnhan.example",
    /** Thời gian chờ trước khi đổi tài khoản nhận tiền có hiệu lực. */
    PAYOUT_HOLD_HOURS: 24,

    /** COD ban đầu của đơn demo (đồng). */
    INITIAL_COD: 500000,

    /** Thời hạn link tra cứu (giây) và độ tua nhanh khi mô phỏng "hết hạn". */
    LINK_TTL_SECONDS: 3600,
    EXPIRE_FAST_FORWARD_SECONDS: 60,

    /**
     * Khóa HMAC CHỈ DÙNG ĐỂ MINH HỌA. Trong hệ thống thật khóa nằm trên máy chủ
     * (KMS/HSM), không bao giờ gửi xuống trình duyệt.
     */
    DEMO_HMAC_SECRET: "secret-key-demo",

    /** Tiền tố hiển thị khi rút gọn mã hash. */
    HASH_PREVIEW_LENGTH: 16
  });

  if (typeof module !== "undefined" && module.exports) module.exports = ELog.config;
})(typeof globalThis !== "undefined" ? globalThis : window);
