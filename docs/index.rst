crypt-charm
===========

**crypt-charm** là hệ thống mẫu cho bài toán *đưa dữ liệu ngân hàng lên đám mây
mà đám mây không đọc được*: mỗi dòng dữ liệu được mã hóa trước khi rời hệ thống
nội bộ, và chỉ người dùng có **tập thuộc tính** thỏa **chính sách truy cập** gắn
với dòng đó mới giải mã được. Nền tảng mật mã là lược đồ CP-ABE đa authority có
thu hồi thuộc tính DAC-MACS :cite:p:`yang2014dacmacs`, cài đặt trên thư viện
Charm :cite:p:`akinyele2013charm`.

.. grid:: 1 1 2 2
   :gutter: 3

   .. grid-item-card:: Lý thuyết
      :link: ly-thuyet/index
      :link-type: doc

      Song tuyến tính, chia sẻ bí mật theo chính sách, CP-ABE, lược đồ
      DAC-MACS và chứng minh tính đúng; mã hóa lai với AES-GCM.

   .. grid-item-card:: Hệ thống
      :link: he-thong/index
      :link-type: doc

      Các node, luồng giao thức, cấu trúc mã nguồn, kiểm thử và các vấn đề
      bảo mật đã biết.

.. toctree::
   :maxdepth: 2
   :caption: Nội dung

   gioi-thieu
   ly-thuyet/index
   he-thong/index
   api
   tham-khao
