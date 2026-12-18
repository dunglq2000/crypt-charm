Giao thức giữa các node
=======================

Tầng vận chuyển
---------------

:py:mod:`cryptcharm.net` thay cho ``socat`` + ``pwntools`` của phiên bản cũ.

* **TLS 1.3 bắt buộc** ở cả server lẫn client. Client TLS 1.2, server TLS 1.2
  và kết nối TCP thường đều bị từ chối, và mỗi trường hợp có test riêng.
* **mTLS** trên mọi cổng service: server yêu cầu chứng chỉ client do CA của hệ
  thống cấp; client kiểm tra chứng chỉ server và hostname (SAN = tên service).
  Ngoại lệ duy nhất là cổng enroll của CA (7000): chỉ server xác thực, vì client
  chưa có chứng chỉ; client được xác thực bằng token.
* **Khung thông điệp**: ``uint32`` big-endian độ dài, theo sau là JSON UTF-8,
  tối đa 16 MiB. Yêu cầu có dạng ``{"op", "params"}``, phản hồi có dạng
  ``{"ok": true, "result"}`` hoặc ``{"ok": false, "error"}``. Lỗi nội bộ không
  bao giờ được gửi về cho peer.
* **Phân quyền** theo tên trong chứng chỉ client (``require_peer``).

Enroll và trust anchor
----------------------

#. ``cert-auth`` sinh CA và ghi ``ca.crt`` vào volume ``pki``. Volume này được
   mount **chỉ đọc** vào mọi service khác.
#. Mỗi service sinh khóa RSA và CSR (CN và SAN là tên service), rồi gọi
   ``enroll`` kèm token trong ``.env``. CA kiểm tra token (so sánh hằng thời
   gian), kiểm tra CN và SAN khớp với danh tính, rồi ký chứng chỉ 30 ngày.
   Chứng chỉ chỉ chứa SAN, ``BasicConstraints(ca=False)`` và EKU
   server/client auth.
#. Service dùng lại chứng chỉ khi khởi động lại, và tự enroll lại nếu chứng chỉ
   còn dưới 7 ngày.

Bảng thao tác
-------------

.. list-table::
   :header-rows: 1
   :widths: 14 22 20 44

   * - Cổng
     - Thao tác
     - Peer được phép
     - Nội dung
   * - 7000
     - ``enroll``
     - (token)
     - CSR → chứng chỉ.
   * - 7001
     - ``get_gpp``
     - mọi service
     - :math:`\GPP`.
   * - 7001
     - ``register_user``
     - data-user
     - CA sinh khóa toàn cục, gửi ``user_record`` cho AA (``add_user``), rồi
       trả ``user_keys``.
   * - 7100
     - ``public_authority``
     - data-owner, data-user
     - ``public_authority()`` (không có SK, VK) và bảng phiên bản.
   * - 7100
     - ``add_user``
     - cert-auth
     - Lưu ``user_record``.
   * - 7100
     - ``issue_keys``
     - data-user
     - USK cho các thuộc tính mà **registry** gán cho người dùng.
   * - 7100
     - ``get_updates``
     - data-user
     - Chuỗi :math:`\UK_s` từ phiên bản đang giữ tới hiện tại; danh sách
       thuộc tính bị thu hồi.
   * - 7100
     - ``revoke``
     - attr-auth
     - Chỉ gọi được từ chính host AA (lệnh quản trị).
   * - 7200
     - ``put_table``
     - data-owner
     - Lưu bảng mã hóa, gửi theo lô 500 dòng.
   * - 7200
     - ``list_tables``, ``get_table``
     - data-owner, data-user
     - Đọc bản mã, có phân trang.
   * - 7200
     - ``apply_ct_update``
     - attr-auth
     - Cloud chạy ``ctupdate`` cho các dòng đang ở phiên bản ``from``.
   * - 7400
     - ``log``
     - cert-auth, attr-auth, cloud, data-owner, data-user
     - Ghi một sự kiện kèm tên peer đã xác thực.
   * - 5000, 5001
     - HTTPS
     - trình duyệt
     - Giao diện web, TLS 1.3, có đăng nhập; cookie ``Secure``, ``HttpOnly``,
       ``SameSite=Strict``.

Thu hồi và phiên bản
--------------------

AA giữ một bộ đếm phiên bản cho từng thuộc tính. Mỗi dòng trên cloud ghi lại
phiên bản của mọi thuộc tính trong chính sách của nó.

.. _fig-revocation:

.. figure:: ../hinh/thu-hoi.svg
   :alt: Trình tự thu hồi thuộc tính CENTRAL của bob
   :width: 100%
   :align: center

   Trình tự thu hồi ``revoke bob CENTRAL``.

Khi chạy
``docker compose exec attr-auth python -m cryptcharm.services.attr_auth revoke bob CENTRAL``:

#. AA bỏ ``CENTRAL`` khỏi registry của ``bob`` rồi chạy
   :prf:ref:`alg-rotate`. Phiên bản tăng từ :math:`n` lên :math:`n+1`, và khóa
   công khai mới được **lưu ngay**, nên các lần mã hóa sau dùng phiên bản mới.
#. AA tính :math:`\UK_s` cho mọi người dùng còn giữ ``CENTRAL`` và lưu lại.
#. AA xếp :math:`\UK_c` (kèm ``from = n``, ``to = n+1``) vào hàng đợi, rồi đẩy
   tới cloud theo thứ tự; nếu cloud không phản hồi thì thử lại mỗi 10 giây.
#. Cloud chỉ cập nhật các dòng có ``versions["CENTRAL"] == n``. Thao tác này
   lũy đẳng, và không đụng tới dòng mã hóa sau khi thu hồi. Mã nguồn cũ cập
   nhật **mọi** dòng và làm hỏng những dòng đó.
#. Lần tới khi người dùng truy cập, ``data-user`` gọi ``get_updates``: người còn
   quyền nhận chuỗi :math:`\UK_s` để ``skupdate``, còn ``bob`` bị bỏ
   :math:`AK_{\texttt{CENTRAL}}`.
