# Demo: Bảo mật thông tin và quyền riêng tư trong giao nhận (E-Logistics)

Trang web mô phỏng trực quan các rủi ro bảo mật phổ biến trong quy trình giao nhận và so sánh trực tiếp **Trước khi bảo vệ** với **Sau khi bảo vệ**.

> **Lưu ý:** Đây là mô phỏng dùng dữ liệu giả để phục vụ thuyết trình, chạy hoàn toàn offline trong một file HTML duy nhất (`index.html`), không kết nối hệ thống thật.

## Nội dung 4 kịch bản minh họa

1. **Lộ địa chỉ & SĐT khách hàng**
   - *Trước khi bảo vệ:* Chỉ cần biết mã đơn (`10231`, `10232`) là xem được toàn bộ tên, SĐT thật và địa chỉ.
   - *Sau khi bảo vệ:* Chỉ đúng shipper phụ trách, đơn đang ở trạng thái *Đang giao* và trong phạm vi **500 m** mới thấy địa chỉ; SĐT thật được thay bằng **số trung gian**.

2. **Mất tài khoản qua trang giả mạo (Phishing)**
   - *Trước khi bảo vệ:* Trang giả (`giaohang-xacnhan.example`) thu thập mật khẩu và OTP, kẻ gian đăng nhập và đổi tài khoản nhận tiền ngay.
   - *Sau khi bảo vệ:* **Passkey** khóa theo tên miền thật (`giaohang.example`) nên tự động chặn trang giả; TOTP dự phòng bị giới hạn quyền và đổi tài khoản nhận tiền phải **chờ duyệt 24 giờ**.

3. **Sửa tiền thu hộ (COD) & chuỗi kiểm toán**
   - *Trước khi bảo vệ:* Một người có thể tự ý sửa COD mà không cần duyệt chéo hay chuỗi băm.
   - *Sau khi bảo vệ:* Áp dụng **duyệt 2 người** (Lan đề xuất, Minh duyệt) và ghi vào **Hash Chain SHA-256**. Có thể thử *Sửa lén bản ghi cũ*, *Tính lại cả chuỗi* và *Đối chiếu checkpoint* để thấy hệ thống phát hiện sai lệch.

4. **Link tra cứu đơn hàng**
   - *Trước khi bảo vệ:* Link dùng mã đơn tuần tự (`don=10231`), sửa mã đơn là xem trộm được đơn khác.
   - *Sau khi bảo vệ:* Link dùng **UUID** + chữ ký **HMAC-SHA256** có thời hạn (`exp`), từ chối link bị sửa hoặc hết hạn, và chỉ hiển thị **trạng thái đơn**.

## Cách chạy

Mở trực tiếp file `index.html` bằng trình duyệt web bất kỳ (Chrome, Edge, Firefox...). Không cần cài đặt thư viện hay máy chủ.
