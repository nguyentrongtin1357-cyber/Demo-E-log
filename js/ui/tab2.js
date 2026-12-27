/**
 * @file tab2.js
 * Giao diện kịch bản 2: Mất tài khoản qua trang giả mạo.
 * Phiên đăng nhập lưu trên SQLite qua HttpOnly cookie, hỗ trợ TOTP RFC 6238 thật
 * và WebAuthn challenge API phía server.
 */
(function (root) {
  "use strict";

  const ELog = root.ELog;
  const { authPolicy } = ELog.core;
  const { config } = ELog;
  const { byId, esc, showMessage, hideResult, bindAll } = ELog.ui.dom;
  const { api } = ELog.ui;
  const copy = ELog.ui.copy;

  const RESULT = "t2Result";
  const { Login, Payout, Method } = authPolicy;

  const domainTag = (d) => `<span class="mono">${esc(d)}</span>`;
  const REAL = config.TRUSTED_DOMAIN;
  const FAKE = config.PHISHING_DOMAIN;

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
    TOTP_INVALID: ({ attemptsRemaining }) => ({
      type: "deny",
      title: "MÃ TOTP 6 SỐ KHÔNG HỢP LỆ",
      body: `<p>Server xác minh RFC 6238 thất bại (mã sai hoặc đã hết chu kỳ 30 giây).${attemptsRemaining !== undefined ? ` Còn <strong>${esc(attemptsRemaining)}</strong> lần thử.` : ""}</p>`,
      explain: "Nhập đúng mã 6 chữ số từ ứng dụng Authenticator (hoặc bật ALLOW_TOTP_PREVIEW=true khi demo cục bộ)."
    }),
    TOTP_LOCKED: () => ({
      type: "deny",
      title: "TẠM KHÓA XÁC MINH TOTP (SAI 5 LẦN LIÊN TIẾP)",
      body: "<p>Server trả HTTP 429 để chống dò mã TOTP (brute-force).</p>",
      explain: "Trạng thái khóa được lưu bền vững trong SQLite. Bấm 'Làm lại' để đặt lại bộ đếm trong demo."
    }),
    [Login.PASSKEY_ORIGIN_MISMATCH]: () => ({
      type: "deny",
      title: "PASSKEY TỪ CHỐI ĐĂNG NHẬP",
      body: `<p>Tên miền hiện tại là ${domainTag(FAKE)}, không khớp ${domainTag(REAL)}.</p>`,
      explain: "Passkey gắn chặt với tên miền thật (RP ID) nên server tự động chặn trang giả mạo."
    }),
    [Login.CREDENTIALS_PHISHED_RESTRICTED]: () => ({
      type: "deny",
      title: "LỘ MẬT KHẨU + TOTP TRÊN TRANG GIẢ (NHƯNG BỊ GIỚI HẠN QUYỀN)",
      body: `<p>Trang giả ${domainTag(FAKE)} vẫn lấy được mật khẩu + TOTP, nhưng server xem đây là thiết bị mới nên giới hạn quyền và khóa đổi tài khoản nhận tiền.</p>`,
      explain: "Giới hạn quyền TOTP trên thiết bị mới giúp kẻ gian không thể rút tiền ngay."
    }),
    [Login.PASSKEY_OK]: ({ challenge }) => ({
      type: "allow",
      title: "ĐĂNG NHẬP AN TOÀN BẰNG PASSKEY",
      body: `<p>Passkey xác thực thành công cho tên miền ${domainTag(REAL)}.${challenge ? ` Challenge server: <span class="mono">${esc(challenge.slice(0, 16))}...</span>` : ""}</p>`,
      explain: `Khóa mật mã khớp đúng tên miền ${REAL} và phiên được lưu trong SQLite qua cookie HttpOnly.`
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

  const PAYOUT_MESSAGES = {
    [Payout.NOT_LOGGED_IN]: () => ({
      type: "deny",
      title: "TỪ CHỐI: CHƯA ĐĂNG NHẬP HỢP LỆ",
      body: "<p>Bạn chưa đăng nhập hoặc phiên đăng nhập đã bị thu hồi trên server.</p>",
      explain: "Chỉ tài khoản có cookie phiên hợp lệ trong SQLite mới được phép yêu cầu đổi tài khoản nhận tiền."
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
      body: `<p>Yêu cầu đã được lưu vào bảng <code>payout_requests</code> (SQLite), tạm giữ ${holdHours} giờ và gửi cảnh báo cho chủ tài khoản.</p>`,
      explain: `Độ trễ ${holdHours} giờ giúp chủ tài khoản kịp hủy yêu cầu và thu hồi toàn bộ phiên nếu có bất thường.`
    }),
    [Payout.CANCELLED_BY_OWNER]: () => ({
      type: "allow",
      title: "ĐÃ HỦY YÊU CẦU & THU HỒI TOÀN BỘ PHIÊN TRÊN SERVER",
      body: "<p>Server đã xóa yêu cầu đổi tài khoản nhận tiền khỏi SQLite và vô hiệu hóa toàn bộ cookie phiên đang mở.</p>",
      explain: "Thời gian chờ 24 giờ cho phép chủ tài khoản chặn đứng thiệt hại ngay khi nhận được cảnh báo bất thường."
    })
  };

  function create(app) {
    let session = { ...authPolicy.NO_SESSION };
    let payoutPending = false;

    function renderSession() {
      const badge = byId("t2SessionBadge");
      const alertBox = byId("t2AlertBox");
      alertBox.hidden = !payoutPending;

      if (!session.loggedIn) {
        badge.className = "status-pill neutral";
        badge.textContent = "Chưa đăng nhập";
        return;
      }

      const methodLabel = session.method === Method.PASSKEY ? "Passkey" : "Mật khẩu + TOTP";
      const deviceLabel = session.isNewDevice ? "thiết bị mới" : "thiết bị quen";
      const isRestricted = app.getMode() === "after" && session.method === Method.PASSWORD_OTP && session.isNewDevice;

      if (session.domain !== REAL) {
        badge.className = "status-pill deny";
        badge.textContent = `Phiên rủi ro — ${methodLabel} (${deviceLabel}, từ ${session.domain})`;
      } else if (isRestricted) {
        badge.className = "status-pill info";
        badge.textContent = `Phiên hạn chế — ${methodLabel} (${deviceLabel})`;
      } else {
        badge.className = "status-pill allow";
        badge.textContent = `Đang đăng nhập (HttpOnly cookie) — ${methodLabel} (${deviceLabel})`;
      }
    }

    async function load() {
      const res = await api.get("/api/auth/state");
      if (res.ok) {
        session = res.data.session;
        payoutPending = Boolean(res.data.payoutPending);
        renderSession();
      }
    }

    async function fetchTotpHint() {
      const res = await api.get("/api/auth/totp-info");
      if (!res.ok) return;
      if (!res.data.previewEnabled) {
        showMessage(RESULT, {
          type: "info",
          title: "CHẾ ĐỘ PRODUCTION: ĐÃ TẮT XEM TRƯỚC MÃ TOTP",
          body: `<p>Tài khoản: <span class="mono">${esc(res.data.account)}</span>. API không trả mã 6 số hoặc secret xuống trình duyệt.</p>`,
          explain: "Để hiển thị mã demo cục bộ, khởi động server với ALLOW_TOTP_PREVIEW=true."
        });
        return;
      }
      byId("t2TotpCode").value = res.data.currentCode;
      showMessage(RESULT, {
        type: "info",
        title: `MÃ TOTP HIỆN TẠI (RFC 6238): ${esc(res.data.currentCode)}`,
        body: `<p>Tài khoản: <span class="mono">${esc(res.data.account)}</span> — còn hiệu lực khoảng <strong>${esc(res.data.remainingSeconds)} giây</strong>.</p>`,
        explain: "Mã 6 chữ số được server tính trực tiếp bằng HMAC-SHA1 theo chuẩn RFC 6238 (chu kỳ 30 giây)."
      });
    }

    async function login() {
      const input = {
        mode: app.getMode(),
        domain: byId("t2Domain").value,
        method: byId("t2Method").value,
        isNewDevice: byId("t2Device").value === "new",
        totpCode: byId("t2TotpCode").value.trim()
      };
      let challenge = null;
      if (app.getMode() === "after" && input.method === Method.PASSKEY && input.domain === REAL) {
        const ch = await api.post("/api/auth/webauthn/options");
        if (ch.ok) challenge = ch.data.challenge;
      }
      const res = await api.post("/api/auth/login", input);
      if (!res.data || !res.data.code) return;
      session = res.data.session;
      payoutPending = Boolean(res.data.payoutPending);
      renderSession();
      showMessage(RESULT, LOGIN_MESSAGES[res.data.code]({ ...input, ...res.data, challenge }));
    }

    async function changePayout() {
      const res = await api.post("/api/auth/payout", { mode: app.getMode() });
      if (!res.ok || !res.data.code) return;
      session = res.data.session;
      payoutPending = Boolean(res.data.payoutPending);
      renderSession();
      showMessage(RESULT, PAYOUT_MESSAGES[res.data.code](res.data));
    }

    async function revoke() {
      const res = await api.post("/api/auth/payout/revoke");
      if (!res.ok) return;
      session = res.data.session;
      payoutPending = false;
      renderSession();
      showMessage(RESULT, PAYOUT_MESSAGES[res.data.code](res.data));
    }

    async function reset() {
      byId("t2Domain").value = REAL;
      byId("t2Method").value = Method.PASSWORD_OTP;
      byId("t2Device").value = "trusted";
      byId("t2TotpCode").value = "";
      await api.post("/api/auth/reset");
      session = { ...authPolicy.NO_SESSION };
      payoutPending = false;
      renderSession();
      hideResult(RESULT);
    }

    return {
      bind() {
        bindAll(["t2Domain", "t2Method", "t2Device"], ["change"], () => hideResult(RESULT));
        byId("t2BtnGetTotp").addEventListener("click", fetchTotpHint);
        byId("t2BtnLogin").addEventListener("click", login);
        byId("t2BtnPayout").addEventListener("click", changePayout);
        byId("t2BtnRevoke").addEventListener("click", revoke);
        byId("t2BtnReset").addEventListener("click", reset);
      },
      applyMode(mode) {
        byId("tab2Desc").textContent = copy.descriptions.tab2[mode];
        renderSession();
      },
      load,
      reset
    };
  }

  ELog.ui.createTab2 = create;
})(typeof globalThis !== "undefined" ? globalThis : window);
