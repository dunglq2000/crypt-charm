Các vấn đề bảo mật đã biết
==========================

Danh sách dưới đây được ghi lại trong quá trình tái cấu trúc. Cột *Trạng thái*
cho biết vấn đề đã được sửa trong ``cryptcharm`` hay đang chờ giai đoạn 2, khi
các service được viết lại.

Đã sửa trong ``cryptcharm`` (giai đoạn 1)
-----------------------------------------

.. list-table::
   :header-rows: 1
   :widths: 35 65

   * - Vấn đề
     - Chi tiết
   * - Khóa AES chỉ khoảng 84 bit
     - ``serialize(k)[:16]`` gồm tiền tố cố định ``3:`` cộng 14 ký tự base64.
       Đã thay bằng KDF SHA-256 (:doc:`../ly-thuyet/ma-hoa-lai`).
   * - Ô dữ liệu không gắn với vị trí
     - Đám mây có thể hoán đổi cột hoặc chuyển dòng sang bảng khác mà không bị
       phát hiện. Nay mỗi ô dùng AAD ``"bảng|cột"``.
   * - ``KeyError`` khi thuộc tính lặp lại trong chính sách
     - ``encrypt`` tra ``authAttrs`` bằng nhãn có chỉ số (``PROV5_0``).
   * - ``ctupdate`` bỏ sót lần xuất hiện lặp lại
     - Chỉ cập nhật đúng khóa trùng tên thuộc tính.
   * - Thu hồi chỉ đúng với một người dùng còn quyền
     - ``ukeygen`` cũ đổi phiên bản sau mỗi lần gọi.
   * - ``deserialize_aa_PK`` đọc ``PK2`` từ ``PK1``
     - Có trong ``revoke_attr.py`` và ``distribute_abe_privatekey.py``.
   * - ``sign_csr`` chép mọi extension của CSR
     - Một CSR xin ``BasicConstraints(ca=True)`` sẽ nhận được chứng chỉ CA con.
       Nay chỉ chép SAN.

Chờ giai đoạn 2
---------------

.. list-table::
   :header-rows: 1
   :widths: 35 65

   * - Vấn đề
     - Chi tiết
   * - AA cấp khóa theo thuộc tính **tự khai**
     - Cổng 2001 nhận ``uid`` và ``user_info`` (gồm cả danh sách thuộc tính)
       từ client, rồi cấp USK cho đúng danh sách đó mà không đối chiếu với
       thuộc tính đã đăng ký và không xác thực người gửi. Bất kỳ ai kết nối
       được tới cổng 2001 đều xin được khóa cho mọi thuộc tính.
   * - Khóa phiên bản ``VK`` bị công khai
     - ``aa-publickeyabe.json`` chứa ``VK`` của mọi thuộc tính và được gửi
       nguyên văn qua cổng 2000. Đám mây khi đã có ``VK`` và :math:`\UK_c` có
       thể suy ra :math:`\gamma = (v - v')/(v \cdot \UK_{c,2})`.
       :py:func:`~cryptcharm.abe.public_authority` đã loại bỏ ``VK``.
   * - Khóa công khai không được cập nhật sau thu hồi
     - Đoạn ghi ``aa-publickeyabe.json`` trong ``revoke_attr.py`` bị comment,
       nên owner tiếp tục mã hóa dữ liệu **mới** bằng phiên bản cũ và người đã
       bị thu hồi vẫn đọc được dữ liệu mới.
   * - ``update_CT.py`` chỉ cập nhật bảng ``Bank``
     - ``list_table = ['Bank']``: năm bảng còn lại không được cập nhật khi thu
       hồi.
   * - AA đọc và ghi khóa bí mật của người dùng
     - ``revoke_attr.py`` sửa trực tiếp ``/home/user-*/user-secretkeyabe-*.json``.
       Theo lược đồ, AA chỉ nên gửi :math:`\UK_s` cho người dùng.
   * - TLS không xác thực
     - Mọi listener đều đặt ``verify=0``; ``pwntools`` không kiểm tra chứng chỉ
       server.
   * - Kênh không mã hóa
     - Cổng 1334 (:math:`\UK_c`) và 1335 (log) dùng TCP thường.
       ``encrypt_table.py`` kết nối tới 2001 mà không bật TLS.
   * - Secret nằm trong mã nguồn
     - Mật khẩu SA của SQL Server và thông tin đăng nhập Azure MySQL được ghi
       thẳng trong nhiều file và đã nằm trong lịch sử git. Cần **đổi mật khẩu**
       trên Azure, không chỉ xóa khỏi code.
   * - SQL ghép chuỗi
     - ``update_CT.py`` và ``webapp.py`` ghép tên bảng và giá trị vào câu SQL
       bằng f-string.

Giới hạn của lược đồ
--------------------

* ``SS512`` chỉ cho khoảng 80 bit an toàn (:doc:`../ly-thuyet/nen-tang`).
* Thu hồi không mã hóa lại các ô AES; người bị thu hồi đã lưu khóa nội dung
  của một dòng thì vẫn đọc được dòng đó (:doc:`../ly-thuyet/dac-macs`).
* Cơ chế thu hồi của DAC-MACS đã được phân tích là có điểm yếu
  :cite:p:`hong2015comments`.
