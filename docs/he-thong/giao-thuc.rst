Giao thức giữa các node
=======================

.. note::

   Trang này mô tả giao thức **hiện tại**: mỗi cổng là một tiến trình
   ``socat`` gọi một script Python đọc stdin và ghi stdout. Phía client dùng
   ``pwntools`` theo kiểu "chờ dấu nhắc rồi gửi" (``sendlineafter``). Giai đoạn
   2 thay toàn bộ cơ chế này bằng một tầng mạng Python thống nhất, gồm TLS có
   xác thực chứng chỉ hai chiều và thông điệp JSON có độ dài; trang này sẽ được
   cập nhật khi giai đoạn 2 hoàn thành.

Bảng cổng
---------

.. list-table::
   :header-rows: 1
   :widths: 10 18 20 12 40

   * - Cổng
     - Server
     - Client
     - TLS
     - Nội dung
   * - 1337
     - cert-auth
     - attr-auth
     - có, ``verify=0``
     - Đăng ký AA: CSR → ``aid``, chứng chỉ, :math:`\GPP`.
   * - 1338
     - cert-auth
     - duser, bank-server-app
     - có, ``verify=0``
     - Đăng ký người dùng: CSR → ``uid``, :math:`\GPP`, chứng chỉ,
       ``user_keys``.
   * - 1339
     - attr-auth
     - cert-auth
     - có, ``verify=0``
     - CA chuyển ``user_record`` của người dùng mới cho AA.
   * - 1340
     - attr-auth
     - duser
     - có, ``verify=0``
     - Người dùng khai báo tập thuộc tính.
   * - 2000
     - attr-auth
     - bank-server-app
     - có, ``verify=0``
     - Gửi khóa công khai của AA (**kèm cả** ``VK``, xem :doc:`bao-mat`).
   * - 2001
     - attr-auth
     - duser
     - có, ``verify=0``
     - ``uid`` + ``user_info`` → USK.
   * - 1334
     - bank-server-app
     - attr-auth
     - **không**
     - :math:`\UK_c` khi thu hồi.
   * - 1335
     - log_node
     - mọi node
     - **không**
     - Bản ghi nhật ký.

``verify=0`` nghĩa là server không yêu cầu chứng chỉ client, còn ``pwntools``
mặc định không kiểm tra chứng chỉ server. Vì vậy TLS ở đây chỉ chống được nghe
lén thụ động, không chống được giả mạo.

Các luồng chính
---------------

Khởi tạo
   CA sinh chứng chỉ và :math:`\GPP` (:prf:ref:`alg-setup`). AA đăng ký với CA
   (1337) rồi chạy :prf:ref:`alg-aa-setup`.

Đăng ký người dùng
   ``duser`` sinh khóa RSA và CSR, rồi gửi CSR lên 1338. CA trả về ``uid``,
   :math:`\GPP`, chứng chỉ và ``user_keys``, đồng thời gửi ``user_record`` sang
   AA qua 1339. ``duser`` khai báo thuộc tính ở 1340.

Cấp khóa
   ``duser`` gửi ``uid`` và tập thuộc tính tới 2001. AA chạy
   :prf:ref:`alg-keygen` rồi trả về USK.

Mã hóa và tải lên
   ``bank-server-app`` lấy khóa công khai của AA từ 2000, đọc bảng từ SQL
   Server, rồi gọi ``encrypt_row`` cho từng dòng với chính sách
   ``((HEAD-DIRECTOR or CIO) and (CENTRAL or PROV5))`` và ghi lên MySQL.

Tải về và giải mã
   ``duser`` đọc bảng trên MySQL rồi gọi ``decrypt_row`` cho từng dòng.

Thu hồi
   Quản trị viên chạy ``revoke_attr.py`` trên AA, chọn người dùng và thuộc
   tính cần thu hồi. AA tính :math:`\UK_s` cho từng người dùng còn quyền và
   gửi :math:`\UK_c` tới 1334. ``bank-server-app`` chạy ``update_CT.py`` để
   cập nhật cột khóa trên MySQL (:prf:ref:`alg-update`).
