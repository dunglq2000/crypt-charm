Kiến trúc
=========

Mỗi vai trò ở :doc:`../gioi-thieu` là một service. Mọi service chạy từ **cùng
một image** (``docker/Dockerfile``); ``docker-compose.yml`` chỉ chọn module
Python khác nhau cho từng service. Có thể chạy toàn bộ hệ thống không cần Docker
bằng ``make devstack`` (xem :doc:`cau-truc-ma-nguon`).

.. important::

   **Mọi phiên trao đổi thông tin đều dùng TLS 1.3**, ở cả hai phía
   (``minimum_version = maximum_version = TLSv1_3``). Giữa các service dùng
   mTLS với chứng chỉ do CA của hệ thống cấp; hai giao diện web dùng HTTPS
   TLS 1.3. Cơ sở dữ liệu nguồn là file SQLite nằm trong node data-owner, nên
   không có phiên mạng nào tới nó.

.. _fig-architecture:

.. figure:: ../hinh/mo-hinh.svg
   :alt: Mô hình hệ thống crypt-charm: các node, vùng tin cậy và đường đi của dữ liệu
   :width: 100%
   :align: center

   Mô hình hệ thống. Màu của mũi tên cho biết thứ đi trên phiên đó: bản rõ,
   bản mã, hay khóa và tham số mật mã. Bản rõ chỉ có trong vùng tin cậy và trên
   HTTPS tới trình duyệt; cloud chỉ nhận bản mã và :math:`\UK_c`.

Đường đi của dữ liệu theo :numref:`fig-architecture`:

#. Nhân viên chọn bảng trên web data-owner (HTTPS 5000).
#. data-owner lấy khóa công khai **hiện tại** của AA (``public_authority``):
   PK và bảng phiên bản, không có SK hay VK.
#. data-owner đọc bảng từ SQLite nguồn, mã hóa từng dòng
   (:numref:`fig-row-encryption`) rồi gửi lên cloud bằng ``put_table``.
#. Lần đầu một người dùng đăng nhập, data-user gọi ``register_user`` ở
   cert-auth; CA sinh khóa toàn cục và chuyển bản ghi người dùng cho AA
   (``add_user``).
#. data-user lấy USK cho các thuộc tính mà registry gán cho người đó
   (``issue_keys``), và mỗi lần truy cập thì đồng bộ :math:`\UK_s`
   (``get_updates``).
#. data-user đọc bản mã từ cloud (``get_table``, theo trang) và giải mã.
#. Trình duyệt chỉ nhận các dòng mà người dùng đủ thuộc tính để đọc.

Khi thu hồi (R), AA gửi :math:`\UK_c` tới cloud; chi tiết ở
:numref:`fig-revocation`.

Vai trò của từng node
---------------------

``cert-auth`` — :py:mod:`cryptcharm.services.cert_auth`
   Lần đầu khởi động, node này sinh CA (RSA 3072, tự ký) và :math:`\GPP`
   (:prf:ref:`alg-setup`), rồi đặt ``ca.crt`` vào volume ``pki`` dùng chung.
   Đây là *trust anchor* mà mọi service khác đọc. Node phục vụ cổng enroll để
   service xin chứng chỉ bằng token, và thực hiện ``register_user``
   (:prf:ref:`alg-register`).

``attr-auth`` — :py:mod:`cryptcharm.services.attr_auth`
   Chạy :prf:ref:`alg-aa-setup` với danh sách thuộc tính trong
   ``config/attributes.json``. Thuộc tính của mỗi người dùng lấy từ
   **registry** trong file đó, không lấy theo client tự khai. Node quản lý
   phiên bản thuộc tính, chạy thu hồi, và đẩy :math:`\UK_c` tới cloud theo
   đúng thứ tự, có thử lại khi lỗi.

``cloud`` — :py:mod:`cryptcharm.services.cloud`
   Lưu bảng đã mã hóa trong SQLite. Khi nhận :math:`\UK_c` từ AA, chính cloud
   chạy ``ctupdate`` (:prf:ref:`alg-update`), đúng như trong DAC-MACS, và chỉ
   cập nhật những dòng đang ở phiên bản cũ.

``data-owner`` — :py:mod:`cryptcharm.services.data_owner`
   Giữ CSDL nguồn (SQLite, tạo từ ``data/bank``). Giao diện web cho phép mã hóa
   và tải một bảng lên cloud, cũng như xem bản rõ. Trước mỗi lần mã hóa, owner
   lấy lại khóa công khai **hiện tại** của AA.

``data-user`` — :py:mod:`cryptcharm.services.data_user`
   Cổng web cho nhân viên. Node đăng nhập người dùng bằng mật khẩu và giữ khóa
   DAC-MACS của từng người. Mỗi lần người dùng truy cập, node đồng bộ khóa
   cập nhật với AA rồi giải mã các dòng mà người đó có quyền đọc.

``log-node`` — :py:mod:`cryptcharm.services.log_node`
   Ghi nhật ký sự kiện dạng JSON Lines. Tên node gửi được lấy từ chứng chỉ đã
   xác thực, nên một node không thể ghi log dưới danh nghĩa node khác.
