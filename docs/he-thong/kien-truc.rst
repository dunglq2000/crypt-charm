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

.. graphviz::
   :caption: Các node và luồng dữ liệu. Mọi mũi tên là một phiên TLS 1.3 (mTLS trừ khi ghi chú khác).
   :align: center

   digraph arch {
     rankdir=LR;
     node [shape=box, style="rounded,filled", fillcolor="#f5f5f5", fontname="Helvetica"];
     edge [fontname="Helvetica", fontsize=10];

     subgraph cluster_bank {
       label="Hạ tầng tin cậy của ngân hàng"; style=dashed; color="#888888";
       ca    [label="cert-auth\n(CA)"];
       aa    [label="attr-auth\n(AA)"];
       owner [label="data-owner\n+ SQLite nguồn"];
       user  [label="data-user\n(cổng người dùng)"];
       log   [label="log-node"];
     }
     cloud   [label="cloud\nSQLite (chỉ bản mã)", shape=cylinder, fillcolor="#fde2e2"];
     browser [label="Trình duyệt", shape=ellipse, fillcolor="#e2ecfd"];

     {aa cloud log owner user} -> ca [label="7000 enroll\n(server-auth)", style=dotted];
     user  -> ca    [label="7001 register_user"];
     ca    -> aa    [label="7100 add_user"];
     owner -> aa    [label="7100 public_authority"];
     user  -> aa    [label="7100 issue_keys,\nget_updates"];
     aa    -> cloud [label="7200 apply_ct_update"];
     owner -> cloud [label="7200 put_table"];
     user  -> cloud [label="7200 get_table"];
     {ca aa owner user cloud} -> log [label="7400 log"];
     browser -> owner [label="HTTPS 5000"];
     browser -> user  [label="HTTPS 5001"];
   }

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
