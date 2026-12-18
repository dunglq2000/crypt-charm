Kiến trúc
=========

Mỗi vai trò ở :doc:`../gioi-thieu` chạy trong một container riêng, khởi động
bằng ``docker compose``. Các container gọi nhau qua tên service trên mạng nội
bộ của compose.

.. _fig-architecture:

.. graphviz::
   :caption: Các node và luồng dữ liệu chính. Nét đứt: kênh hiện **chưa** có TLS.
   :align: center

   digraph arch {
     rankdir=LR;
     node [shape=box, style="rounded,filled", fillcolor="#f5f5f5", fontname="Helvetica"];
     edge [fontname="Helvetica", fontsize=10];

     subgraph cluster_trusted {
       label="Hạ tầng tin cậy"; style=dashed; color="#888888";
       ca    [label="cert-auth\n(CA)"];
       aa    [label="attr-auth\n(AA)"];
       owner [label="bank-server-app\n(data owner)"];
       db    [label="database\nSQL Server\n(bản rõ)", shape=cylinder];
       log   [label="log_node"];
     }

     cloud [label="cloud-db\nMySQL\n(chỉ bản mã)", shape=cylinder, fillcolor="#fde2e2"];
     user  [label="duser\n(data user)", fillcolor="#e2ecfd"];

     aa    -> ca    [label="1337 đăng ký AA"];
     user  -> ca    [label="1338 CSR, đăng ký"];
     ca    -> aa    [label="1339 user record"];
     user  -> aa    [label="1340 thuộc tính"];
     owner -> aa    [label="2000 PK của AA"];
     user  -> aa    [label="2001 xin USK"];
     aa    -> owner [label="1334 UKc", style=dashed];
     db    -> owner [label="1433 đọc dữ liệu"];
     owner -> cloud [label="đẩy bản mã"];
     cloud -> user  [label="tải bản mã"];
     {ca aa owner user} -> log [label="1335", style=dashed];
   }

Vai trò của từng node
---------------------

``cert-auth``
   Khởi động bằng cách sinh chứng chỉ CA tự ký và :math:`\GPP`. Sau đó lắng
   nghe các yêu cầu đăng ký AA (cổng 1337) và người dùng (cổng 1338). Với mỗi
   người dùng, CA cấp ``uid``, ký CSR, chạy :prf:ref:`alg-register`, gửi
   ``user_keys`` cho người dùng và ``user_record`` cho AA.

``attr-auth``
   Chạy :prf:ref:`alg-aa-setup` với tập thuộc tính của ngân hàng. Phục vụ phần
   công khai của authority cho owner (cổng 2000) và khóa thuộc tính cho người
   dùng (cổng 2001). Chạy thu hồi bằng tay qua ``revoke_attr.py``.

``bank-server-app``
   Ứng dụng web Flask ở cổng 5000. Chọn một bảng, đọc từ SQL Server, mã hóa
   từng dòng theo :doc:`../ly-thuyet/ma-hoa-lai` rồi ghi lên MySQL. Nhận
   :math:`\UK_c` ở cổng 1334 để cập nhật cột khóa khi có thu hồi.

``duser``
   Ứng dụng web Flask ở cổng 5001. Đăng nhập, đăng ký với CA và AA, xin USK,
   tải bản mã của một bảng và giải mã.

``database``
   SQL Server 2019, nạp sáu bảng ``Bank``, ``Customer``, ``Branch``,
   ``Account``, ``Card``, ``TransactionLog`` từ các file CSV khi khởi động.

``log_node``
   Nhận bản ghi JSON ``{"id": ..., "log": ...}`` ở cổng 1335 và ghi ra file.
