Cấu trúc mã nguồn
=================

Tiến độ tái cấu trúc
--------------------

.. list-table::
   :header-rows: 1
   :widths: 10 55 15

   * - Giai đoạn
     - Nội dung
     - Trạng thái
   * - 1
     - Package dùng chung ``cryptcharm`` cho CP-ABE, AES-GCM, mã hóa lai và
       PKI; unit test; base image Docker; xóa các thư mục prototype cũ.
     - :bdg-success:`xong`
   * - 2
     - Viết lại tầng mạng (thay ``socat`` + ``pwntools``); chuyển các service
       sang ``services/`` dùng ``cryptcharm``; cấu hình qua biến môi trường;
       MySQL local thay cho Azure.
     - :bdg-warning:`dự kiến`
   * - 3
     - Kiểm thử tích hợp bằng ``docker compose``; kiểm thử bảo mật (TLS từng
       cổng, bắt gói tin tìm bản rõ, quét cloud DB).
     - :bdg-warning:`dự kiến`

Cây thư mục
-----------

.. tab-set::

   .. tab-item:: Hiện tại (sau giai đoạn 1)

      .. code-block:: text

         crypt-charm/
         ├── src/cryptcharm/          # package dùng chung (mới)
         │   ├── abe/
         │   │   ├── maabe.py         # lược đồ DAC-MACS
         │   │   └── serialization.py # JSON <-> phần tử Charm
         │   ├── aes_gcm.py
         │   ├── hybrid.py            # mã hóa/giải mã một dòng
         │   └── pki.py               # CA, CSR, chứng chỉ
         ├── tests/unit/              # unit test (pytest)
         ├── docker/base.Dockerfile   # Python + PBC + Charm + cryptcharm
         ├── docs/                    # tài liệu này
         ├── attr-auth/  cert-auth/  bank-server-app/  duser/  log_node/
         │                            # service cũ, chưa dùng cryptcharm
         ├── database/                # SQL Server + dữ liệu CSV
         ├── docker-compose.yml
         ├── pyproject.toml
         └── Makefile

   .. tab-item:: Mục tiêu (sau giai đoạn 3)

      .. code-block:: text

         crypt-charm/
         ├── src/cryptcharm/          # + net.py (tầng mạng), config.py
         ├── services/
         │   ├── cert-auth/           # Dockerfile (FROM base) + app/
         │   ├── attr-auth/
         │   ├── data-owner/
         │   ├── duser/
         │   ├── log-node/
         │   └── database/
         ├── tests/
         │   ├── unit/
         │   ├── integration/         # chạy trên docker compose
         │   └── security/            # TLS, pcap, cloud DB
         ├── docker/base.Dockerfile
         ├── docker-compose.yml
         ├── docker-compose.test.yml
         ├── .env.example
         └── docs/

Package ``cryptcharm``
----------------------

Trước giai đoạn 1, lớp ``MAABE`` bị chép khoảng mười lần vào các script, và
``pki_helpers.py`` có năm bản khác nhau. Các bản này lệch nhau ở những chỗ quan
trọng: có bản mã hóa khóa riêng bằng passphrase, có bản không; có bản đọc
``updatekey_cloud.json``, có bản đọc ``UpdateKey_Cloud.json``. Package
``cryptcharm`` thay thế toàn bộ:

.. list-table::
   :header-rows: 1
   :widths: 30 70

   * - Module
     - Thay cho
   * - ``cryptcharm.abe.maabe``
     - mọi lớp ``MAABE`` trong ``*/register_*.py``, ``setup_aa_abekey.py``,
       ``distribute_*.py``, ``revoke_attr.py``, ``encrypt_table.py``,
       ``decrypt_table.py``, ``cp_abe_services.py``
   * - ``cryptcharm.abe.serialization``
     - khoảng 20 hàm ``serialize_*``/``Deserialize_*`` viết tay cho từng cấu
       trúc
   * - ``cryptcharm.aes_gcm``
     - ``aes_gcm_128_helpers.py``, ``AES_GCM_TEST.py``
   * - ``cryptcharm.hybrid``
     - ``encrypt_datarow``, ``decrypt_datarow``, ``ct_update``
   * - ``cryptcharm.pki``
     - năm bản ``pki_helpers.py``

Cách serialize mới là tổng quát: mọi phần tử Charm được ghi thành
``{"$e": "..."}`` và mọi tuple thành ``{"$t": [...]}``. Nhờ vậy một cặp hàm
``dumps``/``loads`` dùng được cho mọi khóa, bản mã và khóa cập nhật. Cách này
cũng loại bỏ cả một lớp lỗi kiểu "deserialize ``PK2`` từ ``PK1``" (xem
:doc:`bao-mat`).

Build và chạy
-------------

.. code-block:: console

   $ make base          # build image crypt-charm-base
   $ make test-unit     # chạy unit test trong Docker
   $ make docs          # build tài liệu này vào docs/_build/html
