Mã hóa lai
==========

CP-ABE chỉ mã hóa được một phần tử của :math:`\GT`, và phép tính song tuyến
tính rất đắt. Vì vậy dữ liệu thật được mã hóa bằng mã khối, còn CP-ABE chỉ dùng
để bọc **khóa nội dung**. Đây là mô hình KEM/DEM quen thuộc.

AES-GCM (tóm tắt)
-----------------

AES là mã khối 128 bit; dự án dùng khóa 128 bit. Chế độ GCM
:cite:p:`dworkin2007gcm` gồm hai phần: chế độ đếm (CTR) để mã hóa, và GHASH
trên :math:`\mathbb{F}_{2^{128}}` để sinh **thẻ xác thực** (tag) 128 bit. Thẻ
bao trùm cả bản mã lẫn *dữ liệu liên kết* (AAD), là phần không mã hóa nhưng
được xác thực. GCM vì thế là một lược đồ AEAD: sửa bất kỳ bit nào của bản mã,
nonce hay AAD đều làm giải mã thất bại. Yêu cầu bắt buộc duy nhất là **không
bao giờ dùng lại nonce với cùng khóa**. Dự án sinh nonce ngẫu nhiên 96 bit cho
mỗi ô và mỗi dòng có khóa riêng, nên số lần mã hóa dưới một khóa rất nhỏ.

Định dạng một ô, từ :py:mod:`cryptcharm.aes_gcm`:

.. code-block:: text

   nonce (12 byte) || ciphertext || tag (16 byte)

Mã hóa một dòng
---------------

Hàm :py:func:`cryptcharm.hybrid.encrypt_row` xử lý một dòng
:math:`(m_0, m_1, \dots, m_{n-1})` của bảng ``T`` như sau:

1. Chọn khóa nội dung :math:`k \xleftarrow{\$} \GT`.
2. Dẫn xuất khóa AES:

   .. math::

      K_{\mathrm{AES}} = \mathrm{SHA\text{-}256}\bigl(
        \texttt{"cryptcharm/row-key/v1\textbackslash 0"} \,\|\,
        \mathsf{serialize}(k)\bigr)[0:16].

3. Mã hóa từng ô: :math:`c_j = \mathrm{AES\text{-}GCM}_{K_{\mathrm{AES}}}(m_j;\
   \mathrm{AAD} = \texttt{"T|j"})`.
4. Bọc khóa: :math:`\CT_k = \mathsf{MAABE.encrypt}(\GPP, \mathbb{A}, k, \PK_{AA})`.

Đám mây lưu ``(base64(c_0), ..., base64(c_{n-1}), json(CT_k))`` cùng bảng
phiên bản ``versions`` của các thuộc tính trong chính sách
(:numref:`fig-row-encryption`).

.. _fig-row-encryption:

.. figure:: ../hinh/ma-hoa-dong.svg
   :alt: Mã hóa lai một dòng: AES-GCM cho từng ô, CP-ABE cho khóa nội dung
   :width: 100%
   :align: center

   Mã hóa lai một dòng (:py:func:`cryptcharm.hybrid.encrypt_row`) và
   ``EncryptedRow`` gửi lên cloud.

.. admonition:: Tại sao cần KDF và AAD
   :class: tip

   * Mã nguồn cũ dùng ``serialize(k)[:16]`` làm khóa AES. ``serialize`` trả về
     văn bản dạng ``b'3:KGy79K68...'``, nên 16 byte đầu gồm tiền tố cố định
     ``3:`` cộng 14 ký tự base64, tức chỉ khoảng **84 bit** ngẫu nhiên thay vì
     128. Băm qua SHA-256 cho khóa đủ 128 bit.
   * AAD ``"T|j"`` gắn mỗi ô vào đúng bảng ``T`` và cột ``j``. Đám mây
     không thể hoán đổi hai cột trong một dòng, hay chép một dòng sang bảng
     khác, mà không bị phát hiện (kiểm thử ``test_swapped_cells_detected`` và
     ``test_row_moved_to_other_table_detected``).

Giải mã và thu hồi
------------------

:py:func:`~cryptcharm.hybrid.decrypt_row` giải :math:`\CT_k` bằng
:prf:ref:`alg-decrypt`, dẫn xuất lại :math:`K_{\mathrm{AES}}`, rồi giải từng
ô. Có hai trường hợp thất bại:

* ``PolicyNotSatisfied``: thuộc tính không thỏa chính sách.
* ``DecryptionError``: khóa sai, chẳng hạn người dùng đã bị thu hồi nên
  :math:`k` sai và thẻ GCM không khớp, hoặc dữ liệu bị sửa.

Khi thu hồi, đám mây gọi :py:func:`~cryptcharm.hybrid.apply_cloud_update` trên
cột khóa của mỗi dòng. Hàm này chỉ cập nhật dòng đang ở phiên bản ``from`` của
:math:`\UK_c`; các ô AES không đổi.
