Các vấn đề bảo mật
==================

Danh sách dưới đây ghi lại các vấn đề tìm thấy trong mã nguồn cũ và cách xử lý
từng vấn đề trong quá trình tái cấu trúc.

Mật mã (sửa ở giai đoạn 1)
--------------------------

.. list-table::
   :header-rows: 1
   :widths: 35 65

   * - Vấn đề
     - Cách xử lý
   * - Khóa AES chỉ khoảng 84 bit
     - ``serialize(k)[:16]`` gồm tiền tố cố định ``3:`` cộng 14 ký tự base64.
       Nay dẫn xuất bằng KDF SHA-256 (:doc:`../ly-thuyet/ma-hoa-lai`).
   * - Ô dữ liệu không gắn với vị trí
     - Nay mỗi ô dùng AAD ``"bảng|cột"``.
   * - ``KeyError`` khi thuộc tính lặp lại trong chính sách
     - ``encrypt`` tra ``authAttrs`` theo tên thuộc tính đã bỏ chỉ số.
   * - ``ctupdate`` bỏ sót lần xuất hiện lặp lại
     - Cập nhật mọi nhãn có cùng thuộc tính.
   * - Thu hồi chỉ đúng với một người còn quyền
     - ``revoke`` đổi phiên bản một lần cho tất cả.
   * - ``deserialize_aa_PK`` đọc ``PK2`` từ ``PK1``
     - Thay bằng serialize tổng quát.
   * - ``sign_csr`` chép mọi extension của CSR
     - Chỉ chép SAN; ``BasicConstraints(ca=False)``.

Hệ thống (sửa ở giai đoạn 2)
----------------------------

.. list-table::
   :header-rows: 1
   :widths: 35 65

   * - Vấn đề
     - Cách xử lý
   * - Không phiên nào bắt buộc TLS 1.3; cổng 1334 (:math:`\UK_c`) và 1335
       (log) là TCP thường
     - Mọi cổng pin TLS 1.3 ở cả hai phía; web dùng HTTPS TLS 1.3; có test
       cho từng cổng.
   * - TLS không xác thực (``verify=0``, ``pwntools`` không kiểm chứng chỉ)
     - mTLS với CA của hệ thống, kiểm tra hostname.
   * - AA cấp khóa theo thuộc tính **tự khai**, không xác thực người gửi
     - ``issue_keys`` chỉ nhận ``username`` từ peer ``data-user``; thuộc tính lấy
       từ registry.
   * - Khóa phiên bản ``VK`` bị gửi kèm khóa công khai (cổng 2000)
     - ``public_authority()``; có test.
   * - Khóa công khai không được lưu lại sau thu hồi (dòng ghi file bị comment)
     - ``revoke`` lưu authority mới ngay; owner lấy lại khóa trước mỗi lần mã
       hóa.
   * - :math:`\UK_c` áp lên **mọi** dòng, làm hỏng dòng mã hóa sau thu hồi
     - Phiên bản theo từng dòng; cập nhật lũy đẳng.
   * - ``update_CT.py`` chỉ cập nhật bảng ``Bank``
     - Cloud cập nhật mọi dòng của mọi bảng.
   * - AA sửa trực tiếp file khóa bí mật của người dùng
     - AA chỉ gửi :math:`\UK_s`; khóa nằm ở data-user.
   * - Trang ``/userpage/<uid>`` không cần đăng nhập (IDOR); mật khẩu
       ``admin``/``admin`` cố định trong code
     - Session đăng nhập; mật khẩu ngẫu nhiên trong ``.env``.
   * - Secret nằm trong mã nguồn; SQL ghép chuỗi
     - Mọi secret nằm trong ``.env`` (gitignore); SQL tham số hóa, tên bảng
       theo whitelist.

Hệ thống (tìm thấy ở giai đoạn 3)
---------------------------------

.. list-table::
   :header-rows: 1
   :widths: 35 65

   * - Vấn đề
     - Cách xử lý
   * - log-node nhận sự kiện từ **mọi** chứng chỉ hợp lệ: một định danh không
       phải service (ở đây là ``tester``) ghi được vào nhật ký kiểm toán
     - ``log`` gọi ``require_peer`` với danh sách service ghi log; test hồi quy
       trong ``test_stack.py`` và ``tests/compose/test_live.py``.

Còn lại
-------

* Mật khẩu Azure MySQL cũ còn trong lịch sử git. Server đó không còn tồn tại,
  nên mật khẩu không còn giá trị.
* ``SS512`` chỉ cho khoảng 80 bit an toàn (:doc:`../ly-thuyet/nen-tang`).
* Thu hồi không mã hóa lại các ô AES: người bị thu hồi đã lưu khóa nội dung
  của một dòng thì vẫn đọc được dòng đó (:doc:`../ly-thuyet/dac-macs`).
* Cơ chế thu hồi của DAC-MACS đã được phân tích là có điểm yếu
  :cite:p:`hong2015comments`.
* ``data-user`` là cổng tin cậy: nó giữ khóa của mọi nhân viên và xác thực họ bằng
  mật khẩu. Đây là đánh đổi để giữ giao diện web của bản gốc.
* Web dùng server phát triển của Werkzeug. Môi trường thật nên đặt sau một
  reverse proxy cấu hình TLS 1.3.
