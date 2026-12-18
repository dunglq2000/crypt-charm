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
       PKI; unit test; xóa các thư mục prototype cũ.
     - :bdg-success:`xong`
   * - 2
     - Tầng mạng TLS 1.3 + mTLS thay cho ``socat`` + ``pwntools``; viết lại
       mọi service trên ``cryptcharm``; một image Docker; SQLite cho CSDL nguồn
       và cloud; chạy được không cần Docker (``devstack``); test tích hợp.
     - :bdg-success:`xong`
   * - 3
     - Kiểm thử trên ``docker compose`` thật; sniffer bắt mọi gói tin trên
       bridge, kiểm mọi phiên là TLS 1.3 và không có canary hay secret nào
       trên đường truyền; thống nhất tên (một service, một tên); thêm tài
       khoản ``manager``.
     - :bdg-success:`xong`

Cây thư mục
-----------

.. code-block:: text

   crypt-charm/
   ├── src/cryptcharm/
   │   ├── abe/                  # DAC-MACS + serialize
   │   ├── aes_gcm.py  hybrid.py  pki.py
   │   ├── net.py                # TLS 1.3 / mTLS, khung JSON
   │   └── services/
   │       ├── common.py         # cấu hình, state, enroll, log
   │       ├── cert_auth.py  attr_auth.py  cloud.py  log_node.py
   │       ├── data_owner.py  data_user.py
   │       ├── web.py            # Flask: đăng nhập, HTTPS TLS 1.3
   │       ├── devstack.py       # chạy cả hệ thống trong một process
   │       └── templates/
   ├── config/
   │   ├── attributes.json       # thuộc tính + registry người dùng (AA)
   │   └── policies.json         # chính sách theo bảng (data-owner)
   ├── data/bank/                # schema.sql (SQLite) + <Bảng>.csv
   ├── tests/
   │   ├── unit/                 # thuật toán, tầng mạng, bộ phân tích pcap
   │   ├── integration/          # cả hệ thống, phân quyền, TLS từng cổng, web
   │   └── compose/              # chạy trong container tester; capture.py
   ├── docker/Dockerfile         # charm-build → base → app | test
   ├── docker-compose.yml
   ├── docker-compose.test.yml   # sniffer + tester (giai đoạn 3)
   ├── scripts/
   │   ├── gen_env.py            # sinh .env với secret ngẫu nhiên
   │   └── compose_test.sh       # make compose-test
   ├── docs/                     # Sphinx; hinh/: sơ đồ TikZ → SVG (make diagrams)
   ├── Makefile
   └── pyproject.toml

Mỗi service là một module ``cryptcharm.services.*`` có ``build()``, dùng cho
cả Docker lẫn ``devstack`` và test, và ``main()``, đọc cấu hình từ biến môi
trường. Nhờ đó cùng một đoạn mã chạy cả trong container lẫn trong pytest.

Package ``cryptcharm``
----------------------

.. list-table::
   :header-rows: 1
   :widths: 30 70

   * - Module
     - Thay cho (mã nguồn cũ)
   * - ``abe.maabe``
     - khoảng 10 bản lớp ``MAABE`` chép trong các script
   * - ``abe.serialization``
     - khoảng 20 hàm ``serialize_*``/``Deserialize_*``
   * - ``aes_gcm``, ``hybrid``
     - ``aes_gcm_128_helpers.py``, ``encrypt_table.py``, ``decrypt_table.py``,
       ``cp_abe_services.py``, ``update_CT.py``
   * - ``pki``
     - năm bản ``pki_helpers.py``
   * - ``net``
     - ``multisocat.py`` + ``socat`` + ``pwntools``
   * - ``services.*``
     - các thư mục ``attr-auth/``, ``cert-auth/``, ``bank-server-app/``,
       ``duser/``, ``log_node/``, ``database/``

Chạy
----

.. tab-set::

   .. tab-item:: Docker

      .. code-block:: console

         $ make env          # tạo .env với token/mật khẩu ngẫu nhiên
         $ make up           # docker compose up --build
         $ docker compose cp cert-auth:/pki/ca.crt ./ca.crt   # cho trình duyệt tin cậy
         $ docker compose exec attr-auth python -m cryptcharm.services.attr_auth revoke admin HEAD-DIRECTOR

      Web: ``https://localhost:5000`` (data-owner) và
      ``https://localhost:5001`` (data-user), chỉ mở trên ``127.0.0.1``; mật khẩu
      nằm trong ``.env``. Trên macOS, AirPlay Receiver chiếm cổng 5000: đặt
      ``DATA_OWNER_HOST_PORT``/``DATA_USER_HOST_PORT`` trong ``.env`` (ví dụ 5050/5051).

      Tài khoản web của data-user (thuộc tính lấy từ ``config/attributes.json``),
      với chính sách mặc định ``(HEAD-DIRECTOR or CIO) and (CENTRAL or PROV5)``:

      .. list-table::
         :header-rows: 1

         * - Tài khoản
           - Thuộc tính
           - Giải mã được
           - Mật khẩu (``.env``)
         * - ``admin``
           - ``HEAD-DIRECTOR``, ``CENTRAL``, ``PROV5``
           - có
           - ``DATA_USER_PASSWORD_ADMIN``
         * - ``manager``
           - ``CIO``, ``PROV5``
           - có
           - ``DATA_USER_PASSWORD_MANAGER``
         * - ``user``
           - ``HEAD-DIRECTOR``, ``CIO``
           - không (thiếu thuộc tính vị trí)
           - ``DATA_USER_PASSWORD_USER``

      Mỗi container bị giới hạn 512 MiB RAM (``mem_limit``); khi chạy, cả sáu
      service dùng khoảng 150 MiB. PBC 0.5.14 được build từ mã nguồn (kiểm
      SHA-256) vì Debian bookworm không có gói ``libpbc``.

   .. tab-item:: Không Docker

      .. code-block:: console

         $ make devstack     # cần Charm cài sẵn
         # in ra địa chỉ, mật khẩu và đường dẫn ca.crt; gõ "revoke <user> <ATTR>"

      Trạng thái lưu trong ``.devstack/`` và được giữ lại giữa các lần chạy.
