# Demo: Bảo mật thông tin và quyền riêng tư trong giao nhận (E-Logistics)

![HTML5](https://img.shields.io/badge/HTML5-E34F26?logo=html5&logoColor=white)
![CSS3](https://img.shields.io/badge/CSS3-1572B6?logo=css3&logoColor=white)
![JavaScript](https://img.shields.io/badge/JavaScript-Vanilla_ES6+-F7DF1E?logo=javascript&logoColor=black)
![Web Crypto API](https://img.shields.io/badge/Web_Crypto_API-SHA--256_%7C_HMAC-4A5568)
![Node.js](https://img.shields.io/badge/Node.js-%3E%3D19-339933?logo=node.js&logoColor=white)

## Tổng quan

Ứng dụng web mô phỏng trực quan các rủi ro bảo mật phổ biến trong quy trình giao nhận điện tử (E-Logistics) và cho phép so sánh trực tiếp giữa hai chế độ **Trước khi bảo vệ** và **Sau khi bảo vệ**.

> **Lưu ý:** Toàn bộ dữ liệu là dữ liệu giả phục vụ trình bày, chạy hoàn toàn offline trong trình duyệt và không kết nối hệ thống thật. Khóa HMAC trong `js/config.js` chỉ dùng để minh họa.

## Vấn đề giải quyết

Trong quy trình giao nhận, hệ thống thường đối mặt với bốn rủi ro chính:
- Nhân viên giao hàng hoặc người ngoài xem được địa chỉ và số điện thoại thật của khách hàng khi không có thẩm quyền.
- Tài khoản bị chiếm quyền thông qua trang giả mạo (phishing) và bị đổi tài khoản nhận tiền ngay lập tức.
- Tiền thu hộ (COD) bị sửa đổi bởi một cá nhân mà không có cơ chế duyệt chéo hay nhật ký kiểm toán chống giả mạo.
- Liên kết tra cứu đơn hàng dùng mã tuần tự, không có chữ ký xác thực và không có thời hạn hiệu lực.

## Chức năng chính

Ứng dụng hỗ trợ chuyển đổi chế độ **Trước/Sau**, nút **Làm lại** cho từng tab hoặc toàn bộ trang, cùng 4 kịch bản mô phỏng:

| # | Kịch bản | Trước khi bảo vệ | Sau khi bảo vệ | Cơ chế chính |
|---|---|---|---|---|
| 1 | Lộ địa chỉ & SĐT | Biết mã đơn là xem được toàn bộ thông tin, gồm SĐT thật | Kiểm tra đúng shipper, trạng thái `Đang giao`, khoảng cách ≤ 500 m; thay SĐT thật bằng số trung gian | ABAC (`js/core/accessPolicy.js`) |
| 2 | Mất tài khoản (phishing) | Đăng nhập bằng mật khẩu + OTP trên trang giả, đổi tài khoản nhận tiền ngay | Passkey gắn theo tên miền thật; phiên TOTP trên thiết bị mới bị hạn chế; đổi tài khoản nhận tiền chờ 24 giờ | Origin binding & step-up (`js/core/authPolicy.js`) |
| 3 | Sửa tiền thu hộ (COD) | Một người sửa trực tiếp, không duyệt, không có dấu vết | Quy trình hai người (đề xuất – duyệt), ghi chuỗi băm SHA-256 và đối chiếu checkpoint độc lập | Hash chain & dual control (`js/core/hashChain.js`, `js/core/codLedger.js`) |
| 4 | Link tra cứu đơn | Link chứa mã đơn tuần tự | Dùng UUID + chữ ký HMAC-SHA256 kèm thời hạn (TTL), từ chối khi sai chữ ký hoặc hết hạn | HMAC-SHA256 & timing-safe compare (`js/core/signedLink.js`) |

## Công nghệ sử dụng

| Công nghệ | Vai trò trong dự án |
|---|---|
| HTML5 | Xây dựng khung giao diện 4 tab, hỗ trợ thuộc tính ARIA cơ bản (`role`, `aria-selected`, `aria-live`) |
| CSS3 | Định kiểu giao diện và quản lý màu sắc qua biến CSS |
| JavaScript (Vanilla) | Toàn bộ logic nghiệp vụ và tương tác DOM qua không gian tên `window.ELog` (không dùng ES module để mở trực tiếp bằng `file://`) |
| Web Crypto API | Tính `SHA-256`, `HMAC-SHA256` trên trình duyệt và qua `node:crypto.webcrypto` khi chạy kiểm thử trên Node.js |
| Node.js (`node --test`) | Chạy bộ kiểm thử đơn vị cho các module thuật toán trong `js/core/` |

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
├── .gitignore
├── index.html                 # Khung giao diện chính (4 tab)
├── package.json               # Cấu hình script kiểm thử (npm test)
├── README.md                  # Tài liệu dự án
├── css/
│   └── styles.css             # Giao diện và biến CSS
├── js/
│   ├── config.js              # Hằng số cấu hình dùng chung
│   ├── main.js                # Điểm vào ứng dụng, điều phối chế độ & tab
│   ├── data/
│   │   └── orders.js          # Dữ liệu đơn hàng giả (10231, 10232)
│   ├── core/                  # Thuật toán thuần, không phụ thuộc DOM
│   │   ├── accessPolicy.js    # Kịch bản 1: phân quyền ABAC
│   │   ├── authPolicy.js      # Kịch bản 2: chính sách đăng nhập & đổi payout
│   │   ├── codLedger.js       # Kịch bản 3: sổ cái COD duyệt hai người
│   │   ├── crypto.js          # SHA-256, HMAC-SHA256, so sánh hằng thời gian
│   │   ├── format.js          # Định dạng tiền VND, rút gọn chuỗi hash
│   │   ├── hashChain.js       # Dựng, kiểm tra và tính lại chuỗi băm
│   │   └── signedLink.js      # Phát hành và xác thực link ký số
│   └── ui/                    # Tầng giao diện
│       ├── copy.js            # Nội dung mô tả theo chế độ Trước/Sau
│       ├── dom.js             # Tiện ích DOM và thoát HTML
│       └── tab1.js..tab4.js   # Xử lý tương tác cho từng kịch bản
└── tests/                     # Kiểm thử đơn vị bằng node:test
    ├── accessPolicy.test.js
    ├── authPolicy.test.js
    ├── crypto.test.js
    ├── format.test.js
    ├── hashChain.test.js
    ├── helpers.js
    └── signedLink.test.js
```

## Yêu cầu

- **Chạy giao diện mô phỏng:** Trình duyệt web hiện đại có hỗ trợ Web Crypto API (Chrome, Edge, Firefox...) và bật JavaScript.
- **Chạy kiểm thử đơn vị:** Node.js phiên bản `>= 19` (theo khai báo `engines` trong `package.json`).

## Cài đặt và sử dụng

Dự án không sử dụng dependency ngoài, không cần chạy `npm install`.

### Mở giao diện mô phỏng

1. Mở trực tiếp tệp `index.html` bằng trình duyệt web.
2. Chọn chế độ **Trước khi bảo vệ** hoặc **Sau khi bảo vệ** ở thanh trên cùng.
3. Chuyển qua 4 tab kịch bản và tương tác với các nút thao tác để quan sát kết quả.
4. Nhấn **Làm lại** để đưa từng kịch bản hoặc toàn bộ ứng dụng về trạng thái ban đầu.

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
| `TRUSTED_DOMAIN` | `"giaohang.example"` | Tên miền hợp lệ trong kịch bản phishing |
| `PHISHING_DOMAIN` | `"giaohang-xacnhan.example"` | Tên miền giả mạo trong kịch bản phishing |
| `PAYOUT_HOLD_HOURS` | `24` | Thời gian chờ (giờ) trước khi đổi tài khoản nhận tiền có hiệu lực |
| `INITIAL_COD` | `500000` | Số tiền COD ban đầu (VNĐ) của đơn demo |
| `LINK_TTL_SECONDS` | `3600` | Thời hạn hiệu lực của link tra cứu (giây) |
| `EXPIRE_FAST_FORWARD_SECONDS` | `60` | Độ tua nhanh (giây) sau mốc hết hạn khi mô phỏng |
| `DEMO_HMAC_SECRET` | `"secret-key-demo"` | Khóa HMAC giả chỉ dùng minh họa trên trình duyệt |
| `HASH_PREVIEW_LENGTH` | `16` | Số ký tự đầu hiển thị khi rút gọn mã SHA-256 |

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
- Tổng số test: `33`
- Đạt: `33`
- Thất bại: `0`
- Thời gian chạy: `207.84 ms`

## Giới hạn hiện tại

- Toàn bộ logic kiểm tra, ký số và băm chuỗi chạy ở phía trình duyệt để minh họa luồng; hệ thống thực tế bắt buộc phải thực thi các bước này trên máy chủ.
- Khóa HMAC (`DEMO_HMAC_SECRET`) được đặt cứng trong `js/config.js` nên không đảm bảo bí mật trong môi trường thật (cần quản lý bằng KMS/HSM phía server).
- Không có backend, cơ sở dữ liệu hay tích hợp WebAuthn/TOTP thật; trạng thái ứng dụng chỉ lưu trong bộ nhớ và đặt lại khi tải lại trang.
