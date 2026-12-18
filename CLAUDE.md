# crypt-charm

Hệ thống mẫu: mã hóa dữ liệu ngân hàng (SQL Server) trước khi đưa lên cloud (MySQL),
kiểm soát truy cập bằng CP-ABE đa authority có thu hồi thuộc tính (DAC-MACS,
Yang & Jia 2014) trên thư viện Charm. Mỗi vai trò (CA, AA, data owner, data user,
log) là một container Docker. Chi tiết lý thuyết và kiến trúc: `docs/` (Sphinx).

## Quy tắc bắt buộc

- **TLS 1.3 cho mọi kết nối giữa các node**, ở cả hai phía:
  `minimum_version = maximum_version = ssl.TLSVersion.TLSv1_3`. Không có cổng TCP
  thường, kể cả log. Kết nối giữa các service dùng mTLS với chứng chỉ do CA của hệ
  thống cấp, và kiểm tra hostname theo SAN = tên service. Mọi cổng mới phải có test
  chứng minh rằng client TLS 1.2 và TCP thường bị từ chối.
- **Mọi thao tác mật mã đi qua `src/cryptcharm`.** Không chép lại `MAABE` hay hàm
  serialize vào service. Cần thêm gì thì thêm vào package, kèm unit test.
- Gửi khóa AA cho owner bằng `public_authority()`, không bao giờ gửi `SK` hay `VK`.
- Thuộc tính của người dùng lấy từ registry của AA, **không** lấy theo client tự khai.
- Không ghi secret (mật khẩu DB, token) vào code. Đọc từ biến môi trường hoặc `.env`
  (đã gitignore). Repo chỉ có `.env.example`.
- SQL dùng tham số hóa; tên bảng phải nằm trong whitelist.
- Một số file dùng CRLF (`database/db_.sql`, templates HTML): khi sửa phải giữ nguyên.

## Lệnh

```bash
make base          # build image crypt-charm-base (Python 3.11 + PBC + Charm + cryptcharm)
make test-unit     # unit test trong Docker
make docs          # Sphinx -> docs/_build/html
PYTHONPATH=src python -m pytest -q   # nếu máy có Charm (xem dưới)
```

Chạy test ngoài Docker trên macOS: build PBC 0.5.14 và Charm (JHUISI/charm, nhánh
mặc định, 0.63) vào một conda env Python 3.11. `configure.sh` của Charm đòi `wget`.
Cần `pip install pyparsing`, và đặt `DYLD_LIBRARY_PATH=<env>/lib` khi chạy.

## Cấu trúc

- `src/cryptcharm/`: `abe/maabe.py` (DAC-MACS), `abe/serialization.py` (JSON có
  tag `$e`/`$t`), `aes_gcm.py`, `hybrid.py` (mã hóa từng dòng: khóa AES =
  SHA-256 KDF, AAD `"bảng|cột"`), `pki.py`.
- `tests/unit/`: pytest. Một số test tái hiện lỗi của code cũ, đừng xóa.
- `docker/base.Dockerfile`: base image chung cho mọi service.
- `docs/`: Sphinx rST tiếng Việt (furo, sphinx_proof, sphinx_design, bibtex,
  graphviz). Lý thuyết chỉ nhắc sơ AES, tập trung vào CP-ABE. Build với `-W`
  phải sạch. Trích dẫn mới cần đối chiếu (DOI) trước khi thêm vào `refs.bib`.

## Lịch sử và tiến độ tái cấu trúc

1. **Giai đoạn 1 (xong, nhánh `restructure/phase1-shared-crypto`)**: gom khoảng
   10 bản `MAABE` và 5 bản `pki_helpers.py` vào `cryptcharm`; 46 unit test; base
   image; xóa `cryptoproj/`, `enc_dec/`, `cloud/`, `bank-server/`; xóa code bị
   comment trong `db_.sql`/templates; viết tài liệu Sphinx. Các lỗi đã sửa được
   liệt kê ở `docs/he-thong/bao-mat.rst`.
2. **Giai đoạn 2 (đang làm, nhánh `restructure/phase2-services`)**: thay
   `socat` + `pwntools` bằng tầng mạng Python (`cryptcharm.net`: TLS 1.3, mTLS,
   JSON có độ dài); chuyển các service sang `services/`; cloud DB là container
   MySQL local (Azure chỉ còn là tùy chọn qua env); cấu hình qua env; xóa các thư
   mục service cũ. Code bị comment trong service cũ biến mất cùng file cũ.
3. **Giai đoạn 3**: test tích hợp trên `docker compose`; test bảo mật (TLS từng
   cổng, bắt gói tin tìm canary bản rõ, quét cloud DB).

Mỗi giai đoạn làm trên một nhánh riêng; người dùng review rồi mới sang giai đoạn
sau. Khi xong một giai đoạn, cập nhật `docs/he-thong/*.rst` và file này.

## Lưu ý đã biết

- Curve `SS512` (~80 bit) là pairing đối xứng mà DAC-MACS cần, nên không đổi thẳng
  sang BN254 được.
- Mật khẩu Azure MySQL cũ đã nằm trong lịch sử git và cần được đổi trên Azure.
- Docker daemon trên máy dev có lúc tắt; khi đó base image chưa được kiểm chứng.
