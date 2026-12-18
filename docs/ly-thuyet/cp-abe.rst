Mã hóa dựa trên thuộc tính
==========================

Từ IBE đến ABE
--------------

Mã hóa dựa trên thuộc tính (Attribute-Based Encryption, ABE) bắt nguồn từ
*Fuzzy IBE* :cite:p:`sahai2005fuzzy`: thay vì mã hóa cho đúng một định danh,
bản mã giải được bởi bất kỳ ai có "đủ gần" một tập thuộc tính. Sau đó ABE tách
thành hai nhánh, khác nhau ở chỗ chính sách nằm ở đâu:

.. list-table::
   :header-rows: 1
   :widths: 20 40 40

   * -
     - KP-ABE :cite:p:`goyal2006kpabe`
     - CP-ABE :cite:p:`bethencourt2007cpabe`
   * - Bản mã gắn với
     - tập thuộc tính
     - **chính sách**
   * - Khóa gắn với
     - chính sách
     - **tập thuộc tính**
   * - Ai quyết định quyền đọc
     - authority (khi cấp khóa)
     - **người mã hóa** (khi mã hóa)

Bài toán lưu trữ đám mây cần người sở hữu dữ liệu tự quyết định ai được đọc,
nên dùng **CP-ABE**. Về mặt hình thức, một lược đồ CP-ABE gồm bốn thuật toán:

.. prf:definition:: CP-ABE
   :label: def-cpabe

   * :math:`\mathsf{Setup}() \to (\PK, \mathsf{MSK})`
   * :math:`\mathsf{KeyGen}(\mathsf{MSK}, S) \to \SK_S` với :math:`S` là tập
     thuộc tính.
   * :math:`\Enc(\PK, m, \mathbb{A}) \to \CT` với :math:`\mathbb{A}` là chính
     sách.
   * :math:`\Dec(\CT, \SK_S) \to m` nếu :math:`S` thỏa :math:`\mathbb{A}`, và
     :math:`\bot` nếu không.

   Lược đồ phải **chống thông đồng**: một nhóm người dùng, không ai thỏa
   :math:`\mathbb{A}`, không thể giải mã dù gộp khóa của nhau, kể cả khi hợp
   các tập thuộc tính của họ thỏa :math:`\mathbb{A}`.

Ý tưởng chung của các cài đặt dựa trên song tuyến tính
:cite:p:`bethencourt2007cpabe,waters2011cpabe` như sau. Người mã hóa che
:math:`m` bằng :math:`e(g,g)^{\alpha s}` và chia :math:`s` theo chính sách.
Mỗi thành phần khóa của người dùng được "ngẫu nhiên hóa" bằng một số bí mật
riêng của người đó. Nhờ vậy phép tổ hợp :eq:`eq-reconstruct` chỉ khử được phần
ngẫu nhiên khi mọi thành phần khóa đều đến từ **cùng một** người dùng.

Đa authority và thu hồi
-----------------------

CP-ABE cơ bản có một authority duy nhất giữ khóa chủ và tự cấp mọi thuộc tính.
Trong thực tế, thuộc tính đến từ nhiều nguồn: phòng nhân sự cấp chức vụ, chi
nhánh cấp địa bàn. **ABE đa authority** :cite:p:`chase2007multi,lewko2011decentralizing`
cho phép nhiều authority độc lập cùng cấp khóa, mà không authority nào giải mã
được một mình.

Vấn đề thứ hai là **thu hồi**. Khi người dùng mất một thuộc tính, các khóa đã
cấp vẫn nằm trong tay họ. Cách đơn giản là cấp lại khóa mới cho mọi người và mã
hóa lại toàn bộ dữ liệu, nhưng chi phí quá lớn với dữ liệu trên đám mây.
DAC-MACS :cite:p:`yang2013dacmacs,yang2014dacmacs` giải quyết cả hai vấn đề
bằng **khóa phiên bản** (version key) cho từng thuộc tính. Khi thu hồi:

* AA đổi khóa phiên bản của thuộc tính.
* Mỗi người dùng **còn** quyền nhận một khóa cập nhật nhỏ.
* Đám mây cập nhật bản mã bằng một khóa cập nhật khác mà **không** giải mã
  được gì.

Chi tiết ở :doc:`dac-macs`.
