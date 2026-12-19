# crypt-charm

Hệ thống mẫu: mã hóa dữ liệu ngân hàng trước khi đưa lên cloud, kiểm soát truy cập
bằng CP-ABE đa authority có thu hồi thuộc tính (DAC-MACS, Yang & Jia 2014) trên thư
viện Charm. Có 6 service (cert-auth, attr-auth, cloud, data-owner, data-user,
log-node), chạy từ một image Docker hoặc trong một process (`devstack`). Chi tiết lý
thuyết, giao thức, bảo mật: `docs/` (Sphinx).

## Quy tắc bắt buộc

- **TLS 1.3 cho mọi phiên trao đổi thông tin**, ở cả hai phía:
  `minimum_version = maximum_version = ssl.TLSVersion.TLSv1_3`. Không có cổng TCP
  thường, kể cả log; web cũng là HTTPS TLS 1.3. Mọi kết nối giữa service dùng
  `cryptcharm.net` (mTLS, CA của hệ thống, kiểm hostname = tên service). Mọi cổng
  hoặc thao tác mới phải được thêm vào test "every port" trong
  `tests/integration/test_stack.py` và vào `SERVICE_PORTS` của `tests/compose`
  (`conftest.py`, `test_capture.py`); `make compose-test` phải cho thấy mọi phiên
  có dữ liệu là TLS 1.3. Không thêm phụ thuộc cần kết nối ra ngoài
  từ trình duyệt (ví dụ CDN).
- **Mọi thao tác mật mã đi qua `src/cryptcharm`.** Không chép `MAABE` hay hàm
  serialize vào nơi khác. Thêm gì thì thêm kèm unit test.
- Gửi khóa AA ra ngoài chỉ bằng `public_authority()`, không bao giờ kèm `SK` hay `VK`.
- Thuộc tính của người dùng lấy từ registry `config/attributes.json` (AA), **không**
  theo client tự khai. Charm viết hoa tên thuộc tính, nên registry được chuẩn hóa
  (`normalize_registry`). Tên thuộc tính không được có khoảng trắng.
- Cập nhật bản mã khi thu hồi phải dùng `apply_cloud_update`, vốn kiểm tra phiên
  bản theo từng dòng. Không bao giờ áp `UKc` vô điều kiện.
- Mỗi handler phải gọi `require_peer` để phân quyền theo tên trong chứng chỉ client.
- Không ghi secret vào code. Secret đọc từ env hoặc `.env` (gitignore; tạo bằng
  `scripts/gen_env.py`). Repo chỉ có `.env.example`.
- SQL dùng tham số hóa; tên bảng phải qua whitelist (`tables.json`, `TABLE_RE`).
- DB là SQLite: DB nguồn là file nằm trong data-owner (không có phiên mạng); cloud
  là service riêng lưu SQLite. Lựa chọn này do người dùng chọn (máy dev không có
  MySQL hay SQL Server).

## Quy ước đặt tên

Mỗi service chỉ có một tên, viết theo từng ngữ cảnh:

| Ngữ cảnh | Dạng | Ví dụ |
|---|---|---|
| Định danh (CN/SAN chứng chỉ, `require_peer`, service compose, khóa `endpoints`) | kebab-case | `data-user` |
| Module Python, thư mục template, thuộc tính `Stack`, biến | snake_case | `cryptcharm.services.data_user`, `stack.data_user` |
| Biến môi trường | UPPER_SNAKE theo tên service | `ENROLL_TOKEN_DATA_USER`, `DATA_USER_PASSWORD_ADMIN` |
| Volume compose | `<service>-data` | `data-user-data` |
| Dữ liệu nguồn | `data/bank/<Bảng>.csv`, tên bảng PascalCase như `schema.sql` | `TransactionLog.csv` |

Không dùng tên viết tắt cũ (`duser`, `aa`, `ca`, `lognode`, `owner`, `tb*.csv`).

## Lệnh

```bash
make test          # mọi test trong Docker
make test-local    # PYTHONPATH=src pytest (cần Charm local)
make devstack      # cả hệ thống trong 1 process, không Docker; gõ "revoke <user> <ATTR>"
make env && make up    # docker compose; web https://localhost:5000 (data-owner), :5001 (data-user)
                       # macOS: cổng 5000 bị AirPlay chiếm → DATA_OWNER_HOST_PORT/DATA_USER_HOST_PORT trong .env
docker compose exec attr-auth python -m cryptcharm.services.attr_auth revoke <user> <ATTR>
make compose-test  # giai đoạn 3: compose thật + sniffer, ~40 s; KEEP=1 để giữ stack
make diagrams      # docs/hinh/*.tex → *.svg (LuaLaTeX + dvisvgm)
make docs          # sphinx-build -W, phải sạch
```

Chạy ngoài Docker trên macOS: build PBC 0.5.14 và Charm (JHUISI/charm, 0.63) vào
conda env Python 3.11 (`configure.sh` cần `wget`), `pip install pyparsing flask
pytest`, đặt `DYLD_LIBRARY_PATH=<env>/lib`. `curl` của macOS (LibreSSL) không có cờ
`--tlsv1.3`; dùng không cờ rồi xem `-v`.

## Cấu trúc

- `src/cryptcharm/`: `abe/` (DAC-MACS, serialize `$e`/`$t`), `aes_gcm.py`,
  `hybrid.py` (KDF SHA-256, AAD `"bảng|cột"`, `versions` theo dòng), `pki.py`,
  `net.py` (TLS 1.3/mTLS, khung `uint32 len || JSON`).
- `src/cryptcharm/services/`: mỗi service có `build(settings)`, dùng chung cho
  Docker, devstack và test, và `main()` đọc env. `common.py` lo enroll (token →
  chứng chỉ, trust anchor `/pki/ca.crt`), `JsonStore` (ghi atomic, 0600),
  `EventLog`.
- Cổng: CA 7000 (enroll, server-auth) / 7001, AA 7100, cloud 7200, log 7400, web
  5000/5001.
- `config/`: `attributes.json` (thuộc tính + registry), `policies.json`.
- `data/bank/`: `schema.sql` (SQLite) + `<Bảng>.csv` (`;`, BOM; `TransactionLog.csv` không có header).
- `tests/unit`, `tests/integration` (devstack trên dữ liệu thu nhỏ). Một số test
  tái hiện lỗi của code cũ, đừng xóa.
- `tests/compose`: chỉ chạy trong container `tester` (`CRYPTCHARM_COMPOSE=1`, nếu
  không thì không được thu thập). `capture.py` (thư viện chuẩn) đọc pcap, ráp
  TCP, xếp loại phiên `tls1.3`/`refused`/`empty`/`violation`; unit test ở
  `tests/unit/test_capture.py`. `docker-compose.test.yml` thêm `sniffer`
  (tcpdump trên bridge `cctest0`, `network_mode: host`, service chờ nó healthy) và
  `tester` (định danh `tester` không có quyền gì, IP cố định 172.29.231.250).
  `scripts/compose_test.sh`: project `crypt-charm-test`, secret + canary mới mỗi
  lần, kết quả ở `.compose-test/` (gitignore).
- Tài khoản web data-user: `admin` (HEAD-DIRECTOR, CENTRAL, PROV5) và `manager`
  (CIO, PROV5) giải mã được; `user` (HEAD-DIRECTOR, CIO) thì không (thiếu vị trí).
- `docker/Dockerfile`: các stage `charm-build` → `base` → `app` | `test`.
- `docs/`: Sphinx rST tiếng Việt. Trích dẫn mới phải đối chiếu DOI trước khi thêm
  vào `refs.bib`.

## Lịch sử

1. **Giai đoạn 1** (nhánh `restructure/phase1-shared-crypto`): gom khoảng 10 bản
   `MAABE` và 5 bản `pki_helpers.py` vào `cryptcharm`; unit test; xóa prototype cũ
   (`cryptoproj/`, `enc_dec/`, `cloud/`, `bank-server/`); tài liệu Sphinx.
2. **Giai đoạn 2** (nhánh `restructure/phase2-services`): `cryptcharm.net` thay
   socat + pwntools (bản cũ **không** ép TLS 1.3; 1334/1335 là TCP thường); viết lại
   mọi service; một image; SQLite; devstack; 111 test (unit + tích hợp + web).
   Xóa các thư mục service cũ, nên code bị comment trong đó cũng mất theo. Danh
   sách lỗi đã sửa: `docs/he-thong/bao-mat.rst`.
3. **Giai đoạn 3** (nhánh `restructure/phase3-compose-tests`): Docker build được
   (PBC từ mã nguồn, giới hạn RAM); đổi tên thống nhất (bỏ `duser`, `aa`, `ca`,
   `lognode`, `owner`, `tb*.csv`); tài khoản `manager`; `make compose-test`: 47 +
   4 + 22 test trên compose thật, khoảng 2800 gói/169 phiên, 0 vi phạm, không lộ
   canary hay secret. Lỗi tìm thấy: log-node nhận log từ mọi chứng chỉ (đã sửa).
   Tổng test local: 129.

Mỗi giai đoạn làm trên một nhánh riêng; người dùng review rồi mới sang giai đoạn
sau. Khi xong một giai đoạn, cập nhật `docs/he-thong/*.rst` và file này.

## Lưu ý đã biết

- Giới hạn RAM của người dùng: tổng không quá 8 GB. Mỗi service `mem_limit: 512m`,
  sniffer 256m, tester 1g, `make test` 2g; thực tế cả stack khoảng 150 MiB.
- Smoke test hay `make compose-test` có thu hồi thuộc tính: trước khi giao stack
  dev cho người dùng thì `docker compose down -v`, nếu không `admin` sẽ không giải
  mã được (người dùng đã gặp).
- Debian bookworm không có `libpbc`, nên Dockerfile build PBC 0.5.14 từ
  crypto.stanford.edu (kiểm SHA-256). Charm lấy từ nhánh mặc định trừ khi đặt
  `CHARM_REF`.
- Cổng web chỉ bind `127.0.0.1`.
- Giấy phép: cả dự án là LGPL-3.0-or-later (`LICENSE`, kèm `LICENSES/GPL-3.0.txt`),
  cùng giấy phép với Charm. `abe/maabe.py` sửa từ Charm: giữ header ghi nguồn gốc.
- Curve `SS512` (~80 bit) là pairing đối xứng mà DAC-MACS cần.
- Mật khẩu Azure MySQL cũ còn trong lịch sử git, nhưng server đó không còn tồn tại
  (người dùng xác nhận), nên không cần xử lý.

## Quy định về tài liệu

Sơ đồ vẽ bằng TikZ trong `docs/hinh/*.tex`, dùng style chung `docs/hinh/sodo.sty`
(font Fira, màu theo nội dung: đỏ là bản rõ, xanh là bản mã, cam là khóa; nền
trắng để đọc được ở dark mode). `make diagrams` xuất ra SVG (chữ thành path) và
SVG được commit, nên `make docs` không cần LaTeX. Nhúng bằng `.. figure::` có
`:name:`/nhãn để `:numref:`. Sửa kiến trúc hay giao thức thì sửa sơ đồ theo:
`mo-hinh` (node, cổng, đường đi dữ liệu), `ma-hoa-dong` (`EncryptedRow`),
`thu-hoi` (trình tự thu hồi).

Phần chứng minh được đặt trong

```rst
.. admonition:: Chứng minh
   :class: danger, dropdown

   Ở đây có chứng minh.
```
