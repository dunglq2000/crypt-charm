# crypt-charm

Hệ thống mẫu mã hóa dữ liệu ngân hàng trước khi đưa lên cloud và kiểm soát quyền
đọc bằng mã hóa dựa trên thuộc tính (CP-ABE).

**Tài liệu đầy đủ: <https://dunglq2000.github.io/crypt-charm/>**

Cloud chỉ lưu bản mã. Mỗi dòng dữ liệu được mã hóa một lần dưới một chính sách, ví dụ:

```text
(HEAD-DIRECTOR or CIO) and (CENTRAL or PROV5)
```

Ai có tập thuộc tính thỏa chính sách thì giải mã được. Khi một người bị thu hồi thuộc
tính, cloud cập nhật bản mã đang lưu mà không cần giải mã, còn những người khác vẫn
đọc bình thường.

Lược đồ được dùng là DAC-MACS (Yang và Jia, 2014,
[doi:10.1109/TPDS.2013.253](https://doi.org/10.1109/TPDS.2013.253)), cài đặt trên thư
viện [Charm](https://github.com/JHUISI/charm).

## Mô hình

![Mô hình hệ thống: các node, vùng tin cậy và đường đi của dữ liệu](docs/hinh/mo-hinh.svg)

| Service | Nhiệm vụ |
|---|---|
| `cert-auth` | Cấp chứng chỉ X.509 cho các service, sinh tham số toàn cục, đăng ký người dùng |
| `attr-auth` | Quản lý thuộc tính, cấp khóa theo registry, thu hồi thuộc tính |
| `data-owner` | Giữ cơ sở dữ liệu gốc, mã hóa từng dòng rồi tải lên cloud |
| `cloud` | Lưu bản mã và cập nhật bản mã khi có thu hồi |
| `data-user` | Cổng web để nhân viên đọc những dòng mình có quyền |
| `log-node` | Ghi nhật ký sự kiện của các service |

Mỗi ô được mã hóa bằng AES-128-GCM, còn khóa của mỗi dòng được bọc bằng CP-ABE. Mọi
kết nối mạng đều dùng TLS 1.3; giữa các service là mTLS.

## Chạy thử

Cần Docker (có Compose), `make` và Python 3.

```bash
make env    # tạo .env với token và mật khẩu ngẫu nhiên
make up     # build image và chạy 6 service
```

Trên macOS, AirPlay Receiver thường chiếm cổng 5000. Khi đó hãy thêm vào `.env` trước
khi chạy `make up`:

```bash
DATA_OWNER_HOST_PORT=5050
DATA_USER_HOST_PORT=5051
```

`make up` chạy ở foreground, nên hãy gõ các lệnh `docker compose` bên dưới ở một terminal
khác. Khi các service đã chạy:

1. Mở <https://localhost:5000> (data-owner), đăng nhập và mã hóa một bảng.
2. Mở <https://localhost:5001> (data-user), đăng nhập và xem bảng đó.

Nếu đã đổi cổng trong `.env` thì dùng cổng tương ứng.

| Trang | Tài khoản | Mật khẩu trong `.env` | Đọc được dữ liệu |
|---|---|---|---|
| data-owner | `admin` | `DATA_OWNER_PASSWORD` | có (bản gốc) |
| data-user | `admin` | `DATA_USER_PASSWORD_ADMIN` | có |
| data-user | `manager` | `DATA_USER_PASSWORD_MANAGER` | có |
| data-user | `user` | `DATA_USER_PASSWORD_USER` | không, vì thiếu thuộc tính địa bàn |

Trình duyệt sẽ cảnh báo vì chứng chỉ do CA riêng của hệ thống cấp. Lấy chứng chỉ CA để
thêm vào danh sách tin cậy:

```bash
docker compose cp cert-auth:/pki/ca.crt ./ca.crt
```

Thử thu hồi một thuộc tính, rồi tải lại trang bằng tài khoản `admin` để thấy tài khoản
này mất quyền đọc:

```bash
docker compose exec attr-auth python -m cryptcharm.services.attr_auth revoke admin HEAD-DIRECTOR
```

Để dừng và xóa toàn bộ trạng thái, kể cả các lần thu hồi: `docker compose down -v`.

## Kiểm thử

```bash
make test           # unit test và test tích hợp, trong Docker
make compose-test   # chạy hệ thống thật bằng Docker Compose và bắt gói tin
```

`make compose-test` ghi lại mọi gói tin giữa các service, rồi kiểm tra rằng mọi phiên có
trao đổi dữ liệu đều là TLS 1.3 và không có dữ liệu mẫu, mật khẩu hay token nào lộ trên
đường truyền. Chi tiết: [Kiểm thử](https://dunglq2000.github.io/crypt-charm/he-thong/kiem-thu.html).

## Cấu trúc thư mục

```text
src/cryptcharm/   thư viện mật mã, tầng mạng TLS 1.3 và các service
config/           thuộc tính, người dùng và chính sách theo bảng
data/bank/        schema và dữ liệu mẫu
tests/            unit, tích hợp, và test trên Docker Compose
docs/             tài liệu Sphinx và sơ đồ TikZ
```

## Đọc thêm

- [Kiến trúc](https://dunglq2000.github.io/crypt-charm/he-thong/kien-truc.html): các node và đường đi của dữ liệu
- [DAC-MACS](https://dunglq2000.github.io/crypt-charm/ly-thuyet/dac-macs.html): lược đồ, chứng minh và cơ chế thu hồi
- [Cấu trúc mã nguồn](https://dunglq2000.github.io/crypt-charm/he-thong/cau-truc-ma-nguon.html): cách tổ chức code và cách chạy không cần Docker
- [Các vấn đề bảo mật](https://dunglq2000.github.io/crypt-charm/he-thong/bao-mat.html): những lỗi đã sửa và hạn chế còn lại

## Giới hạn

Đây là hệ thống mẫu, không dùng cho dữ liệu thật:

- Đường cong `SS512` chỉ cho khoảng 80 bit an toàn.
- DAC-MACS hỗ trợ nhiều authority, nhưng hệ thống này chỉ triển khai một `attr-auth`.
- Cơ chế thu hồi của DAC-MACS đã được chỉ ra là có điểm yếu. Ngoài ra, người đã lưu khóa
  của một dòng từ trước vẫn đọc được dòng đó sau khi bị thu hồi.
- Giao diện web chạy bằng server phát triển của Flask.

## Giấy phép

Copyright (c) 2023-2026 Lê Quốc Dũng, Huỳnh Nguyễn Uyển Nhi.

Dự án phát hành theo [GNU LGPL phiên bản 3](LICENSE) hoặc mới hơn
(`LGPL-3.0-or-later`), cùng giấy phép với Charm. LGPL bổ sung cho
[GNU GPL phiên bản 3](LICENSES/GPL-3.0.txt), nên repo kèm cả hai văn bản. File
[`src/cryptcharm/abe/maabe.py`](src/cryptcharm/abe/maabe.py) được sửa từ bản cài đặt
của Charm.
