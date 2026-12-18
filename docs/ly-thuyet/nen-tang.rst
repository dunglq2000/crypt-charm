Kiến thức nền tảng
==================

Ánh xạ song tuyến tính
----------------------

.. prf:definition:: Ánh xạ song tuyến tính
   :label: def-pairing

   Cho :math:`\GG` và :math:`\GT` là hai nhóm cyclic cấp nguyên tố :math:`p`,
   :math:`g` là phần tử sinh của :math:`\GG`. Ánh xạ
   :math:`e : \GG \times \GG \to \GT` là **song tuyến tính** (bilinear pairing)
   nếu:

   1. *Song tuyến tính:* :math:`e(g^a, g^b) = e(g, g)^{ab}` với mọi
      :math:`a, b \in \Zp`.
   2. *Không suy biến:* :math:`e(g, g) \neq 1`.
   3. *Tính được:* :math:`e` tính được hiệu quả.

Vì cả hai đối số cùng thuộc :math:`\GG`, đây là song tuyến tính **đối xứng**
(Type 1). DAC-MACS được phát biểu trên song tuyến tính đối xứng, nên dự án dùng
đường cong siêu kỳ dị ``SS512`` (Type A của thư viện PBC
:cite:p:`lynn2007pbc`): :math:`\GG` là nhóm con cấp :math:`p \approx 2^{160}`
của nhóm điểm của đường cong trên trường :math:`\mathbb{F}_q`,
:math:`q \approx 2^{512}`. Song tuyến tính lần đầu được dùng xây dựng mã hóa
dựa trên định danh trong :cite:t:`boneh2001ibe`; ABE là bước tổng quát hóa
tiếp theo.

.. warning::

   ``SS512`` chỉ cho khoảng 80 bit an toàn, dưới mức 128 bit mà NIST khuyến
   nghị, và Charm cũng cảnh báo điều này khi khởi tạo nhóm. Đường cong
   ``BN254`` (128 bit) là song tuyến tính **bất đối xứng**
   :math:`\GG_1 \times \GG_2 \to \GT`, nên không thể đổi thẳng sang mà phải
   chuyển lược đồ sang Type 3. Tên đường cong được gom vào một hằng số
   ``DEFAULT_CURVE`` trong :py:mod:`cryptcharm.abe.maabe` để thuận tiện cho
   việc này.

Trong Charm, các phép toán trên được viết đúng như ký hiệu toán học:
``g ** a`` là :math:`g^a`, ``~x`` là nghịch đảo, ``pair(g, h)`` là
:math:`e(g, h)`, và ``group.hash(x, G1)`` là hàm băm
:math:`\Hash : \{0,1\}^* \to \GG` được mô hình hóa như random oracle.

Chính sách truy cập và chia sẻ bí mật
-------------------------------------

Một **chính sách** là công thức logic đơn điệu (chỉ có ``and`` và ``or``) trên
tên thuộc tính, ví dụ ``(HEAD-DIRECTOR or CIO) and (CENTRAL or PROV5)``. Charm
biểu diễn chính sách dưới dạng **cây truy cập**: mỗi lá là một thuộc tính, mỗi
nút trong là một cổng ngưỡng (``and`` với :math:`n` con là ngưỡng
:math:`n`-trên-:math:`n`, ``or`` là ngưỡng 1-trên-:math:`n`). Cây truy cập
tương đương với một sơ đồ chia sẻ bí mật tuyến tính (LSSS)
:cite:p:`beimel1996secure`.

.. prf:definition:: Chia bí mật theo cây
   :label: def-tree-sharing

   Để chia bí mật :math:`s \in \Zp` theo cây, gán :math:`s` cho gốc. Với mỗi
   nút có ngưỡng :math:`k` và bí mật :math:`s_v`, chọn đa thức ngẫu nhiên
   :math:`q_v` bậc :math:`k-1` với :math:`q_v(0) = s_v`, rồi gán cho con thứ
   :math:`j` giá trị :math:`q_v(j)`. Giá trị gán cho lá ứng với thuộc tính
   :math:`x` gọi là **phần chia** :math:`\lambda_x`.

Một tập thuộc tính :math:`S` **thỏa** chính sách nếu có thể chọn ra một tập lá
:math:`I` có nhãn thuộc :math:`S` sao cho đi ngược lên gốc, tại mỗi nút luôn có
đủ :math:`k` con được chọn. Khi đó, nội suy Lagrange tại 0 ở từng nút cho ra
các **hệ số** :math:`w_i` (tích các hệ số Lagrange dọc đường từ lá lên gốc)
thỏa mãn

.. math::
   :label: eq-reconstruct

   \sum_{i \in I} w_i \lambda_i = s.

Trong Charm, ``util.calculateSharesList`` chia bí mật,
``util.prune(policy, S)`` tìm tập lá :math:`I` (hoặc trả về ``False``), và
``util.getCoefficients(policy)`` tính các :math:`w_i`.

.. prf:example:: Chính sách của ngân hàng
   :label: ex-bank-policy

   Với ``(HEAD-DIRECTOR or CIO) and (CENTRAL or PROV5)``, gốc là cổng ``and``
   2-trên-2 nên chọn :math:`q(x) = s + c\,x`. Nhánh trái nhận
   :math:`s_1 = q(1) = s + c` và nhánh phải nhận :math:`s_2 = q(2) = s + 2c`.
   Hai cổng ``or`` có ngưỡng 1 nên chuyển nguyên giá trị xuống các con:

   .. math::

      \lambda_{\texttt{HEAD-DIRECTOR}} = \lambda_{\texttt{CIO}} = s + c, \qquad
      \lambda_{\texttt{CENTRAL}} = \lambda_{\texttt{PROV5}} = s + 2c.

   Người dùng có :math:`\{\texttt{HEAD-DIRECTOR}, \texttt{CENTRAL}\}` khôi phục
   bằng hệ số Lagrange tại 0 với hai điểm 1 và 2 là :math:`w = (2, -1)`:
   :math:`2(s + c) - (s + 2c) = s`. Người chỉ có
   :math:`\{\texttt{HEAD-DIRECTOR}\}` có một phương trình với hai ẩn
   :math:`s, c`, nên không xác định được :math:`s`.

.. note::

   Khi một thuộc tính xuất hiện nhiều lần, ví dụ
   ``(HEAD-DIRECTOR and PROV5) or (CIO and PROV5)``, Charm gắn chỉ số cho từng
   lần xuất hiện (``PROV5_0``, ``PROV5_1``). Mỗi lần xuất hiện có phần chia
   riêng, nên bản mã phải đánh khóa theo **nhãn có chỉ số**, còn khóa của người
   dùng đánh khóa theo **tên thuộc tính**. Mã nguồn cũ trộn lẫn hai cách này
   nên bị lỗi ``KeyError: 'PROV5_0'``.
