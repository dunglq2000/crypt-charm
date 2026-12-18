Giới thiệu
==========

Bài toán
--------

Một ngân hàng muốn lưu cơ sở dữ liệu (khách hàng, tài khoản, thẻ, giao dịch...)
trên dịch vụ đám mây nhưng không tin đám mây đủ để giao bản rõ. Đồng thời, quyền
xem dữ liệu phải **chi tiết theo vai trò và địa bàn**: chẳng hạn chỉ *Giám đốc
khối* hoặc *CIO* làm việc ở *Trung tâm* hoặc *Tỉnh 5* mới được đọc bảng
``Customer``. Danh sách người dùng thay đổi liên tục, và khi một người mất một
thuộc tính (chuyển công tác, nghỉ việc) thì người đó phải mất quyền đọc ngay,
kể cả với dữ liệu đã nằm sẵn trên đám mây.

Mã hóa khóa công khai thông thường không giải được bài toán này: mỗi dòng phải
mã hóa riêng cho từng người nhận, và mỗi lần thêm hay bớt người phải mã hóa lại
toàn bộ. Mã hóa dựa trên thuộc tính theo chính sách bản mã (CP-ABE)
:cite:p:`bethencourt2007cpabe` cho phép người sở hữu dữ liệu mã hóa **một lần**
dưới một chính sách như

.. math::

   (\texttt{HEAD-DIRECTOR} \lor \texttt{CIO}) \land (\texttt{CENTRAL} \lor \texttt{PROV5})

và bất kỳ ai có khóa ứng với tập thuộc tính thỏa chính sách đều giải mã được,
mà không cần biết trước danh sách người nhận.

Các vai trò
-----------

.. list-table::
   :header-rows: 1
   :widths: 22 18 60

   * - Vai trò
     - Node
     - Nhiệm vụ
   * - Certificate Authority (CA)
     - ``cert-auth``
     - Sinh tham số toàn cục :math:`\GPP`; cấp chứng chỉ X.509 cho mọi
       service; sinh khóa toàn cục của người dùng.
   * - Attribute Authority (AA)
     - ``attr-auth``
     - Quản lý một tập thuộc tính; cấp khóa bí mật thuộc tính cho người dùng;
       thực hiện thu hồi thuộc tính (sinh khóa cập nhật).
   * - Data owner
     - ``data-owner``
     - Giữ CSDL gốc (SQLite nội bộ), mã hóa từng dòng rồi đẩy lên đám mây.
   * - Data user
     - ``data-user``
     - Cổng web cho nhân viên: đăng ký, nhận khóa, tải bản mã về và giải mã.
   * - Cloud
     - ``cloud``
     - Chỉ lưu bản mã và cập nhật bản mã khi có thu hồi. Được giả định *trung
       thực nhưng tò mò* (honest-but-curious): làm đúng giao thức nhưng sẽ đọc
       mọi thứ nó thấy.
   * - Log
     - ``log-node``
     - Ghi nhật ký sự kiện của các node.

Mô hình tin cậy
---------------

* CA được tin cậy hoàn toàn nhưng **không** tham gia giải mã: CA không giữ khóa
  thuộc tính nào nên tự nó không đọc được dữ liệu.
* Mỗi AA được tin cậy với các thuộc tính mà nó quản lý.
* Đám mây là bên tấn công thụ động: mọi thứ lưu trên đám mây coi như bị lộ.
  Mạng là bên tấn công chủ động, nên mọi phiên trao đổi thông tin dùng
  **TLS 1.3** có xác thực hai chiều (xem :doc:`he-thong/giao-thuc` và
  :doc:`he-thong/kiem-thu`).
* Người dùng có thể **thông đồng**: hai người, mỗi người thỏa một nửa chính
  sách, không được phép gộp khóa để giải mã (xem
  :prf:ref:`thm-collusion`).
