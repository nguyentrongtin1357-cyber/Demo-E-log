# Demo: Bảo mật thông tin và quyền riêng tư trong giao nhận (E-Logistics)

![HTML5](https://img.shields.io/badge/HTML5-E34F26?logo=html5&logoColor=white)
![CSS3](https://img.shields.io/badge/CSS3-1572B6?logo=css3&logoColor=white)
![JavaScript](https://img.shields.io/badge/JavaScript-Vanilla_ES6+-F7DF1E?logo=javascript&logoColor=black)
![Web Crypto API](https://img.shields.io/badge/Web_Crypto_API-SHA--256_%7C_HMAC-4A5568)
![Node.js](https://img.shields.io/badge/Node.js-%3E%3D19-339933?logo=node.js&logoColor=white)

## Tổng quan

Ứng dụng web mô phỏng các rủi ro bảo mật phổ biến trong quy trình giao nhận điện tử (E-Logistics) và cho phép so sánh trực tiếp giữa hai chế độ **Trước khi bảo vệ** và **Sau khi bảo vệ**.

Toàn bộ logic kiểm tra ABAC, xác thực (RFC 6238 TOTP & WebAuthn challenge API), chuỗi băm kiểm toán SHA-256 + checkpoint độc lập và ký/xác minh HMAC-SHA256 đều thực thi **phía máy chủ** (`server/index.js`) và lưu trạng thái bền vững bằng **SQLite** (`node:sqlite`). Khóa bí mật HMAC chỉ tồn tại trên server (biến môi trường `HMAC_SECRET` hoặc khóa CSPRNG sinh tự động tại `data/.hmac-key` đã gitignore).

## Vấn đề giải quyết

Trong quy trình giao nhận, hệ thống thường đối mặt với bốn rủi ro chính:
- Nhân viên giao hàng hoặc người ngoài xem được địa chỉ và số điện thoại thật của khách hàng khi không có thẩm quyền.
- Tài khoản bị chiếm quyền thông qua trang giả mạo (phishing) và bị đổi tài khoản nhận tiền ngay lập tức.
- Tiền thu hộ (COD) bị sửa đổi bởi một cá nhân mà không có cơ chế duyệt chéo hay nhật ký kiểm toán chống giả mạo.
- Liên kết tra cứu đơn hàng dùng mã tuần tự, không có chữ ký xác thực và không có thời hạn hiệu lực.

## Sơ đồ rủi ro – biện pháp

Sơ đồ ánh xạ ba nhóm rủi ro cốt lõi trong giao nhận sang các biện pháp **phân quyền**, **xác thực** và **bảo vệ dữ liệu** được minh họa trực tiếp trong ứng dụng:

```mermaid
flowchart LR
    R1["Rủi ro: Lộ địa chỉ & SĐT"] --> P1["Phân quyền (ABAC, rate limit)"]
    R1 --> D1["Bảo vệ dữ liệu (che SĐT, giới hạn trường hiển thị, Access Log)"]

    R2["Rủi ro: Mất tài khoản (Phishing)"] --> A1["Xác thực (Passkey gắn tên miền, TOTP step-up, chờ 24h & thu hồi phiên)"]

    R3["Rủi ro: Sửa dữ liệu (COD & Link)"] --> P2["Phân quyền (chặn tự duyệt / SoD)"]
    R3 --> D2["Bảo vệ dữ liệu (Hash chain SHA-256, checkpoint độc lập, HMAC-SHA256 có hạn & thu hồi)"]

    P1 --> T1["Tab 1: Lộ địa chỉ & SĐT"]
    D1 --> T1
    A1 --> T2["Tab 2: Mất tài khoản"]
    P2 --> T3["Tab 3: Sửa tiền COD"]
    D2 --> T3
    D2 --> T4["Tab 4: Link tra cứu"]
```

## Chức năng chính

Ứng dụng hỗ trợ chuyển đổi chế độ **Trước/Sau**, nút **Làm lại** cho từng tab hoặc toàn bộ trang, cùng 4 kịch bản mô phỏng:

| # | Kịch bản | Trước khi bảo vệ | Sau khi bảo vệ | Cơ chế chính |
|---|---|---|---|---|
| 1 | Lộ địa chỉ & SĐT | Biết mã đơn là xem được toàn bộ thông tin, gồm SĐT thật | Kiểm tra đúng shipper, trạng thái `Đang giao`, khoảng cách ≤ 500 m; thay SĐT thật bằng số trung gian; ghi **Access Log** và tạm khóa sau 3 lần sai quyền liên tiếp | ABAC & rate limit (`js/core/accessPolicy.js`) |
| 2 | Mất tài khoản (phishing) | Đăng nhập bằng mật khẩu + OTP trên trang giả, đổi tài khoản nhận tiền ngay | Passkey gắn theo tên miền thật; phiên TOTP trên thiết bị mới bị hạn chế; đổi tài khoản nhận tiền chờ 24 giờ kèm cảnh báo **Hủy yêu cầu & thu hồi phiên** | Origin binding, step-up & session revoke (`js/core/authPolicy.js`) |
| 3 | Sửa tiền thu hộ (COD) | Một người sửa trực tiếp, không duyệt, không có dấu vết | Phân tách nhiệm vụ (**chặn tự duyệt**), ghi chuỗi băm SHA-256 và hiển thị **Checkpoint độc lập** để đối chiếu | Hash chain & SoD (`js/core/hashChain.js`, `js/core/codLedger.js`) |
| 4 | Link tra cứu đơn | Link chứa mã đơn tuần tự | Dùng UUID + chữ ký HMAC-SHA256, hỗ trợ **thu hồi link**, có thời hạn (TTL) và đánh dấu tham số bị sửa/hết hạn/thu hồi | HMAC-SHA256, revocation & timing-safe compare (`js/core/signedLink.js`) |

## Công nghệ sử dụng

| Công nghệ | Vai trò trong dự án |
|---|---|
| HTML5 | Xây dựng khung giao diện 4 tab, hỗ trợ thuộc tính ARIA cơ bản (`role`, `aria-selected`, `aria-live`) |
| CSS3 | Định kiểu giao diện và quản lý màu sắc qua biến CSS |
| JavaScript (Vanilla) | Tương tác giao diện qua `window.ELog` và gọi REST API (`js/ui/api.js`); tái sử dụng các module thuần `js/core/` trực tiếp trên server |
| Node.js (`node:http`, `node:crypto`) | Máy chủ HTTP & REST API, quản lý cookie phiên `HttpOnly`, RFC 6238 TOTP và sinh challenge WebAuthn |
| SQLite (`node:sqlite`) | Lưu bền vững Access Log, rate limit, phiên đăng nhập, yêu cầu đổi payout, chuỗi băm COD, checkpoint độc lập và danh sách link thu hồi |
| Web Crypto API | Tính `SHA-256`, `HMAC-SHA256` dùng chung giữa môi trường kiểm thử và server qua `node:crypto.webcrypto` |
| Node.js (`node --test`) | Chạy bộ kiểm thử đơn vị và kiểm thử tích hợp API |

## Kiến trúc hệ thống

Mã nguồn tách biệt giữa tầng thuật toán thuần (không phụ thuộc DOM) và tầng giao diện:

```mermaid
flowchart LR
    Config["js/config.js"] --> Core["js/core/* (Hàm thuần)"]
    Data["js/data/orders.js"] --> UI["js/ui/tab1..4.js"]
    Core --> UI
    Copy["js/ui/copy.js"] --> UI
    Dom["js/ui/dom.js"] --> UI
    UI --> Main["js/main.js"]
    Main --> HTML["index.html"]
```

- Các module trong `js/core/` nhận dữ liệu đầu vào và trả về kết quả kèm mã lý do (ví dụ: `NOT_ASSIGNED`, `TOO_FAR`, `BAD_SIGNATURE`).
- Tầng `js/ui/` chuyển mã lý do thành thông báo hiển thị và thoát HTML qua `esc()` trong `js/ui/dom.js`.
- Thứ tự thẻ `<script defer>` trong `index.html` thể hiện thứ tự phụ thuộc: `config` → `data` → `core` → `ui` → `main`.

## Cấu trúc dự án

```text
Demo-E-log/
├── .editorconfig
├── .gitignore                 # Loại trừ .env, data/, *.db, .hmac-key
├── index.html                 # Khung giao diện chính (4 tab)
├── package.json               # Script start & test
├── README.md                  # Tài liệu dự án
├── css/
│   └── styles.css             # Giao diện và biến CSS
├── server/                    # Backend Node.js + SQLite (không gửi xuống client)
│   ├── .env.example           # Mẫu cấu hình biến môi trường
│   ├── db.js                  # Schema & kết nối SQLite (node:sqlite)
│   ├── env.js                 # Nạp .env và khởi tạo KMS/TLS/WebAuthn config
│   ├── index.js               # HTTP/HTTPS server & REST API (/api/*)
│   ├── kms.js                 # Lớp quản lý khóa HMAC (local-envelope AES-256-GCM & key rotation)
│   ├── totp.js                # Triển khai TOTP chuẩn RFC 6238
│   └── webauthn.js            # Xác minh WebAuthn assertion ES256 (chống replay/phishing/clone)
├── js/
│   ├── config.js              # Hằng số cấu hình không nhạy cảm
│   ├── main.js                # Kiểm tra health API, điều phối chế độ & tab
│   ├── data/
│   │   └── orders.js          # Dữ liệu đơn hàng giả (10231, 10232)
│   ├── core/                  # Thuật toán thuần (tái sử dụng trên server & test)
│   │   ├── accessPolicy.js    # Kịch bản 1: phân quyền ABAC & rate limit
│   │   ├── authPolicy.js      # Kịch bản 2: chính sách đăng nhập & đổi payout
│   │   ├── codLedger.js       # Kịch bản 3: sổ cái COD & SoD
│   │   ├── crypto.js          # SHA-256, HMAC-SHA256, so sánh hằng thời gian
│   │   ├── format.js          # Định dạng tiền VND, rút gọn chuỗi hash
│   │   ├── hashChain.js       # Dựng, kiểm tra và tính lại chuỗi băm
│   │   └── signedLink.js      # Phát hành, thu hồi và xác thực link ký số
│   └── ui/                    # Tầng giao diện gọi REST API
│       ├── api.js             # Wrapper fetch gửi cookie HttpOnly
│       ├── copy.js            # Nội dung mô tả theo chế độ Trước/Sau
│       ├── dom.js             # Tiện ích DOM và thoát HTML
│       └── tab1.js..tab4.js   # Xử lý tương tác cho từng kịch bản
└── tests/                     # Kiểm thử đơn vị & tích hợp API (node:test)
    ├── accessPolicy.test.js
    ├── authPolicy.test.js
    ├── crypto.test.js
    ├── format.test.js
    ├── hashChain.test.js
    ├── helpers.js
    ├── server.test.js         # Kiểm thử API backend + SQLite + TOTP
    └── signedLink.test.js
```

## Yêu cầu

- **Chạy giao diện mô phỏng:** Trình duyệt web hiện đại có hỗ trợ Web Crypto API (Chrome, Edge, Firefox...) và bật JavaScript.
- **Chạy kiểm thử đơn vị:** Node.js phiên bản `>= 19` (theo khai báo `engines` trong `package.json`).

## Cài đặt và sử dụng

Dự án không sử dụng dependency ngoài, không cần chạy `npm install`.

### Khởi chạy ứng dụng (Backend + Giao diện)

1. *(Tùy chọn)* Sao chép `server/.env.example` thành `.env` ở thư mục gốc và khai báo `HMAC_SECRET`, `PORT`, `DB_PATH`, `RP_ID`. Nếu không tạo `.env`, server tự sinh khóa CSPRNG và lưu cục bộ tại `data/.hmac-key` (đã có trong `.gitignore`).
2. Khởi động máy chủ:

```powershell
node server/index.js
```
*(hoặc `npm start` trên CMD / Git Bash)*

3. Mở trình duyệt tại `http://localhost:3000`. Trạng thái kết nối backend hiển thị ở thanh trên cùng (`Server SQLite OK`).

### Chạy kiểm thử

Tại thư mục gốc dự án:

```bash
npm test
```

Trên Windows PowerShell nếu chính sách thực thi chặn `npm.ps1`, chạy trực tiếp bằng Node.js:

```powershell
node --test "tests/**/*.test.js"
```

## Cấu hình

Các hằng số được tập trung tại `js/config.js` (`ELog.config`):

| Hằng số | Giá trị mặc định | Ý nghĩa |
|---|---|---|
| `ACCESS_RADIUS_M` | `500` | Bán kính (m) cho phép shipper xem địa chỉ chi tiết |
| `DELIVERING_STATUS` | `"Đang giao"` | Trạng thái đơn duy nhất cho phép mở địa chỉ |
| `MAX_DENIED_ATTEMPTS` | `3` | Số lần truy vấn bị từ chối liên tiếp trước khi tạm khóa (Tab 1) |
| `TRUSTED_DOMAIN` | `"giaohang.example"` | Tên miền hợp lệ trong kịch bản phishing |
| `PHISHING_DOMAIN` | `"giaohang-xacnhan.example"` | Tên miền giả mạo trong kịch bản phishing |
| `PAYOUT_HOLD_HOURS` | `24` | Thời gian chờ (giờ) trước khi đổi tài khoản nhận tiền có hiệu lực |
| `INITIAL_COD` | `500000` | Số tiền COD ban đầu (VNĐ) của đơn demo |
| `COD_ACTORS` | `["Lan", "Minh"]` | Danh sách nhân sự dùng để kiểm tra phân tách nhiệm vụ (Tab 3) |
| `LINK_TTL_SECONDS` | `3600` | Thời hạn hiệu lực của link tra cứu (giây) |
| `EXPIRE_FAST_FORWARD_SECONDS` | `60` | Độ tua nhanh (giây) sau mốc hết hạn khi mô phỏng |
| `HASH_PREVIEW_LENGTH` | `16` | Số ký tự đầu hiển thị khi rút gọn mã SHA-256 |

Biến môi trường phía server (mẫu tại `server/.env.example`):

| Biến | Mặc định | Ý nghĩa |
|---|---|---|
| `PORT` | `3000` | Cổng HTTP/HTTPS của máy chủ |
| `KMS_PROVIDER` | `local-envelope` | Chế độ quản lý khóa (`local-envelope` mã hóa AES-256-GCM hoặc `env`) |
| `KMS_MASTER_KEY` | tự sinh | Khóa chủ dùng giải mã envelope khi dùng `local-envelope` |
| `HMAC_SECRET` | tự sinh CSPRNG | Khóa bí mật HMAC-SHA256 đang hoạt động (chế độ `env`) |
| `HMAC_PREVIOUS_SECRETS` | rỗng | Danh sách khóa cũ để xoay vòng khóa không gián đoạn |
| `DB_PATH` | `data/elog.db` | Đường dẫn tệp cơ sở dữ liệu SQLite |
| `RP_ID` | `localhost` | Tên miền Relying Party cho WebAuthn |
| `ALLOWED_ORIGINS` | `http(s)://localhost:PORT, https://giaohang.example` | Danh sách origin hợp lệ khi xác minh WebAuthn |
| `ALLOW_TOTP_PREVIEW` | `false` | Mặc định tắt preview mã 6 số giống production; đặt `true` nếu muốn hiện nút "Lấy mã" |
| `TLS_CERT_PATH` / `TLS_KEY_PATH` | rỗng | Tùy chọn đường dẫn chứng chỉ để chạy HTTPS trực tiếp |

## Ví dụ đầu vào / đầu ra

Các ví dụ dưới đây phản ánh kết quả trả về từ các hàm thuần trong `js/core/` ở chế độ **Sau khi bảo vệ**:

- **Phân quyền xem địa chỉ (`accessPolicy.decideAddressAccess`)**
  - Đầu vào: đơn `10231` (giao cho `Shipper A`), người truy vấn `Shipper A`, trạng thái `Đang giao`, khoảng cách `500` m → Đầu ra: `decision: "allow"`, `code: "OK"`, hiển thị `id`, `name`, `proxyPhone`, `address`.
  - Đầu vào: khoảng cách `501` m → Đầu ra: `decision: "partial"`, `code: "TOO_FAR"`, chỉ hiển thị `id`, `ward`.
  - Đầu vào: người truy vấn `Người lạ` → Đầu ra: `decision: "deny"`, `code: "NOT_ASSIGNED"`.
- **Đăng nhập trên trang giả (`authPolicy.protectedLogin`)**
  - Đầu vào: `giaohang-xacnhan.example`, phương thức `passkey` → Đầu ra: `decision: "deny"`, `code: "PASSKEY_ORIGIN_MISMATCH"`, không tạo phiên.
- **Chuỗi băm kiểm toán (`codLedger.CodLedger`)**
  - Đầu vào: sửa lén nội dung khối đầu tiên rồi gọi `verify()` → Đầu ra: `valid: false`, `code: "BLOCK_MISMATCH"`, `step: "Khởi tạo"`.
  - Đầu vào: gọi `rehash()` để tính lại toàn bộ chuỗi rồi đối chiếu checkpoint cũ → Đầu ra: `matchesCheckpoint: false`.
- **Link tra cứu ký số (`signedLink.verify`)**
  - Đầu vào: đổi `uuid` sang đơn khác hoặc kéo dài `exp` → Đầu ra: `valid: false`, `code: "BAD_SIGNATURE"`.
  - Đầu vào: chữ ký đúng nhưng `nowSeconds > exp` → Đầu ra: `valid: false`, `code: "EXPIRED"`.

## Kiểm thử và kết quả

Bộ kiểm thử nằm trong `tests/` và bao phủ 6 nhóm chức năng: `accessPolicy`, `authPolicy`, `crypto` (đối chiếu vector chuẩn SHA-256 của `'abc'` và HMAC-SHA256 RFC 4231 test case 2), `format`, `hashChain`/`codLedger` và `signedLink`.

Kết quả chạy thực tế lệnh `node --test "tests/**/*.test.js"` trên Node.js `v26.13.0`:
- Tổng số test: `46`
- Đạt: `46`
- Thất bại: `0`
- Thời gian chạy: `405.64 ms`

## Giới hạn hiện tại

- `server/kms.js` đã hỗ trợ mã hóa khóa cục bộ bằng AES-256-GCM (`local-envelope`), mã định danh `kid` và xoay vòng khóa (`HMAC_PREVIOUS_SECRETS`); khi triển khai lên cloud thực tế cần cắm adapter AWS KMS / Google Cloud KMS hoặc HSM có tài khoản cloud tương ứng.
- `server/webauthn.js` đã hoàn thiện xác minh mật mã ECDSA P-256 (ES256) trên assertion (`clientDataJSON`, `challenge` một lần, `origin`, `rpIdHash`, cờ `UP`, `signCount` chống sao chép) và server hỗ trợ HTTPS qua `TLS_CERT_PATH`/`TLS_KEY_PATH`; trình duyệt vẫn cần chứng chỉ HTTPS tin cậy (hoặc `localhost`) và thiết bị có authenticator thật để đăng ký khóa phần cứng.
- TOTP (`server/totp.js`) xác minh theo đúng chuẩn RFC 6238, mặc định tắt preview (`ALLOW_TOTP_PREVIEW=false`) và tự khóa HTTP `429` sau 5 lần nhập sai liên tiếp.
