/**
 * @file tab2.js
 * Giao diện kịch bản 2: Mất tài khoản qua trang giả mạo.
 * Quyết định đăng nhập và đổi tài khoản nhận tiền do core.authPolicy đưa ra.
 */
(function (root) {
  "use strict";

  const ELog = root.ELog;
  const { authPolicy } = ELog.core;
  const { config } = ELog;
  const { byId, esc, showMessage, hideResult, bindAll } = ELog.ui.dom;
  const copy = ELog.ui.copy;

  const RESULT = "t2Result";
  const { Login, Payout } = authPolicy;

  const domainTag = (d) => `<span class="mono">${esc(d)}</span>`;
  const REAL = config.TRUSTED_DOMAIN;
  const FAKE = config.PHISHING_DOMAIN;

  /** Thông điệp đăng nhập theo mã kết quả. */
  const LOGIN_MESSAGES = {
    [Login.LEGACY_PHISHED]: ({ passkeyRequested }) => ({
      type: "deny",
      title: "ĐĂNG NHẬP TRÊN TRANG GIẢ (LỘ TÀI KHOẢN)",
      body: passkeyRequested
        ? `<p>Chế độ trước bảo vệ chưa có Passkey; trang ${domainTag(FAKE)} chuyển sang hỏi mật khẩu + OTP và đánh cắp tài khoản.</p>`
        : `<p>Trang ${domainTag(FAKE)} đã thu thập mật khẩu và mã OTP.</p>`,
      explain: "Mật khẩu và OTP không tự kiểm tra tên miền nên người dùng nhập vào trang giả vẫn bị đánh cắp."
    }),
    [Login.LEGACY_OK]: ({ domain, passkeyRequested }) => ({
      type: "allow",
      title: "ĐĂNG NHẬP THÀNH CÔNG",
      body: passkeyRequested
        ? `<p>Chế độ trước bảo vệ chưa hỗ trợ Passkey; người dùng đăng nhập vào ${domainTag(domain)} bằng Mật khẩu + OTP.</p>`
        : `<p>Đăng nhập vào ${domainTag(domain)} bằng Mật khẩu + OTP.</p>`,
      explain: `Người dùng đăng nhập bình thường trên trang thật ${REAL}.`
    }),
    [Login.PASSKEY_ORIGIN_MISMATCH]: () => ({
      type: "deny",
      title: "PASSKEY TỪ CHỐI ĐĂNG NHẬP",
      body: `<p>Tên miền hiện tại là ${domainTag(FAKE)}, không khớp ${domainTag(REAL)}.</p>`,
      explain: "Passkey gắn chặt với tên miền thật nên tự động chặn đứng trang giả mạo."
    }),
    [Login.CREDENTIALS_PHISHED_RESTRICTED]: () => ({
      type: "deny",
      title: "LỘ MẬT KHẨU + TOTP TRÊN TRANG GIẢ (NHƯNG BỊ GIỚI HẠN QUYỀN)",
      body: `<p>Trang giả ${domainTag(FAKE)} vẫn lấy được mật khẩu + TOTP, nhưng hệ thống thật xem đây là thiết bị mới nên giới hạn quyền và khóa đổi tài khoản nhận tiền.</p>`,
      explain: "Hệ thống không kiểm soát được trang giả, nhưng giới hạn quyền TOTP trên thiết bị mới giúp kẻ gian không thể rút tiền ngay."
    }),
    [Login.PASSKEY_OK]: () => ({
      type: "allow",
      title: "ĐĂNG NHẬP AN TOÀN BẰNG PASSKEY",
      body: `<p>Passkey xác thực thành công cho tên miền ${domainTag(REAL)}.</p>`,
      explain: `Khóa mật mã khớp đúng tên miền ${REAL} nên cho phép đăng nhập đầy đủ quyền.`
    }),
    [Login.TOTP_NEW_DEVICE_RESTRICTED]: () => ({
      type: "info",
      title: "ĐĂNG NHẬP TOTP TRÊN THIẾT BỊ MỚI — QUYỀN HẠN CHẾ",
      body: `<p>Đăng nhập bằng Mật khẩu + TOTP trên thiết bị mới tại ${domainTag(REAL)}; các thao tác nhạy cảm bị khóa.</p>`,
      explain: "TOTP trên thiết bị mới bị giới hạn quyền để giảm rủi ro nếu mã bị lộ."
    }),
    [Login.TOTP_TRUSTED_OK]: () => ({
      type: "allow",
      title: "ĐĂNG NHẬP TOTP TRÊN THIẾT BỊ QUEN",
      body: `<p>Đăng nhập bằng Mật khẩu + TOTP trên thiết bị quen tại ${domainTag(REAL)}.</p>`,
      explain: "Trên thiết bị quen, TOTP dự phòng hoạt động bình thường nhưng vẫn khuyến nghị dùng Passkey."
    })
  };

  /** Thông điệp khi đổi tài khoản nhận tiền. */
  const PAYOUT_MESSAGES = {
    [Payout.NOT_LOGGED_IN]: () => ({
      type: "deny",
      title: "TỪ CHỐI: CHƯA ĐĂNG NHẬP HỢP LỆ",
      body: "<p>Bạn chưa đăng nhập hoặc phiên đăng nhập trước đó đã bị từ chối.</p>",
      explain: "Chỉ tài khoản đã đăng nhập thành công mới được phép yêu cầu đổi tài khoản nhận tiền."
    }),
    [Payout.IMMEDIATE_CHANGE]: () => ({
      type: "deny",
      title: "ĐỔI TÀI KHOẢN NHẬN TIỀN NGAY LẬP TỨC (NGUY HIỂM)",
      body: "<p>Tiền thu hộ sẽ chuyển sang tài khoản mới ngay sau khi bấm xác nhận.</p>",
      explain: "Không có thời gian chờ và không kiểm tra lại nên kẻ gian chiếm quyền là rút được tiền ngay."
    }),
    [Payout.LOCKED_NEW_DEVICE]: () => ({
      type: "deny",
      title: "BỊ KHÓA: PHIÊN TOTP THIẾT BỊ MỚI KHÔNG ĐƯỢC ĐỔI TÀI KHOẢN",
      body: `<p>Thao tác nhạy cảm bị khóa trên phiên TOTP thiết bị mới. Vui lòng xác thực lại bằng Passkey trên ${domainTag(REAL)}.</p>`,
      explain: "Khóa thao tác nhạy cảm trên thiết bị mới giúp ngăn kẻ gian dùng OTP đánh cắp để đổi nơi nhận tiền."
    }),
    [Payout.QUEUED_FOR_REVIEW]: ({ holdHours }) => ({
      type: "info",
      title: `ĐÃ GỬI YÊU CẦU ĐỔI TÀI KHOẢN — CHỜ ${holdHours} GIỜ & NỀN TẢNG DUYỆT`,
      body: `<p>Hệ thống yêu cầu xác thực mạnh lại, đưa yêu cầu vào hàng đợi ${holdHours} giờ, gửi cảnh báo cho chủ tài khoản và chờ nền tảng duyệt.</p>`,
      explain: `Kết hợp xác thực mạnh lại, độ trễ ${holdHours} giờ và nền tảng duyệt giúp chủ tài khoản kịp hủy nếu có bất thường.`
    })
  };

  function create(app) {
    let session = { ...authPolicy.NO_SESSION };

    const clearSession = () => { session = { ...authPolicy.NO_SESSION }; };

    function login() {
      const input = {
        domain: byId("t2Domain").value,
        method: byId("t2Method").value,
        isNewDevice: byId("t2Device").value === "new"
      };
      const isProtected = app.getMode() === "after";
      const verdict = isProtected ? authPolicy.protectedLogin(input) : authPolicy.legacyLogin(input);
      session = verdict.session;
      showMessage(RESULT, LOGIN_MESSAGES[verdict.code]({ ...input, ...verdict }));
    }

    function changePayout() {
      const verdict = authPolicy.decidePayoutChange(session, app.getMode() === "after");
      showMessage(RESULT, PAYOUT_MESSAGES[verdict.code](verdict));
    }

    function reset() {
      byId("t2Domain").value = REAL;
      byId("t2Method").value = authPolicy.Method.PASSWORD_OTP;
      byId("t2Device").value = "trusted";
      clearSession();
      hideResult(RESULT);
    }

    return {
      bind() {
        bindAll(["t2Domain", "t2Method", "t2Device"], ["change"], () => {
          clearSession();
          hideResult(RESULT);
        });
        byId("t2BtnLogin").addEventListener("click", login);
        byId("t2BtnPayout").addEventListener("click", changePayout);
        byId("t2BtnReset").addEventListener("click", reset);
      },
      applyMode(mode) {
        byId("tab2Desc").textContent = copy.descriptions.tab2[mode];
      },
      reset
    };
  }

  ELog.ui.createTab2 = create;
})(typeof globalThis !== "undefined" ? globalThis : window);
