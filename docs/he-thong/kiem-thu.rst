Kiểm thử
========

Trước đây việc kiểm thử được làm bằng tay với ``pwntools``: kết nối tới từng
cổng, gửi dữ liệu, rồi nhìn log để đoán xem dữ liệu đi qua là bản rõ hay bản
mã. Cách này không lặp lại được, không chạy tự động được, và dễ bỏ sót. Bộ
kiểm thử mới chia làm ba tầng.

Unit test
---------

Nằm trong ``tests/unit``, chạy trực tiếp trên ``cryptcharm`` mà không cần
container nào khác:

.. code-block:: console

   $ make test-unit
   # hoặc, nếu máy đã có Charm:
   $ PYTHONPATH=src python -m pytest -q

.. list-table::
   :header-rows: 1
   :widths: 25 75

   * - File
     - Kiểm tra
   * - ``test_maabe.py``
     - :prf:ref:`thm-correct` với nhiều tập thuộc tính; từ chối người không
       đủ thuộc tính; chống thông đồng; chính sách có thuộc tính lặp lại; thu
       hồi với nhiều người dùng còn quyền (:prf:ref:`thm-revocation`);
       :math:`\UK_s` gắn với từng người; bản mã mới sau thu hồi.
   * - ``test_serialization.py``
     - Round-trip mọi đối tượng của lược đồ; đối tượng sau khi deserialize vẫn
       giải mã được; phần công khai của authority không chứa
       :math:`\alpha, \beta, \gamma, v_x`.
   * - ``test_hybrid.py``
     - Round-trip một dòng có tiếng Việt và giá trị ``NULL``; không có bản rõ
       trong dữ liệu lưu; mỗi dòng có khóa và nonce mới; phát hiện hoán đổi ô
       hoặc chuyển dòng sang bảng khác; thu hồi qua ``update_row_key``.
   * - ``test_aes_gcm.py``
     - Round-trip; phát hiện sửa tag, bản mã, nonce, cắt ngắn, sai khóa, sai
       AAD.
   * - ``test_pki.py``
     - Chứng chỉ do CA cấp thì hợp lệ; chứng chỉ của CA khác hoặc đã hết hạn
       bị từ chối; CSR không xin được quyền CA; khóa riêng PEM có và không có
       passphrase.

Một số test được viết để **tái hiện lỗi của mã nguồn cũ**. Chẳng hạn
``test_repeated_attribute_in_policy`` làm code cũ crash với
``KeyError: 'PROV5_0'``, và ``test_csr_cannot_request_ca_rights`` thất bại với
``sign_csr`` cũ.

Kiểm thử tích hợp (giai đoạn 3)
-------------------------------

Dựng toàn bộ hệ thống bằng ``docker-compose.test.yml``, rồi chạy các luồng ở
:doc:`giao-thuc` từ đầu đến cuối: đăng ký, cấp khóa, mã hóa sáu bảng, giải mã
và so sánh với dữ liệu CSV gốc, thu hồi rồi kiểm tra người bị thu hồi không
còn đọc được.

Kiểm thử bảo mật (giai đoạn 3)
------------------------------

Thay cho việc dùng ``pwntools`` nhìn bằng mắt, kiểm thử bảo mật gồm ba phần:

TLS trên từng cổng
   Với mỗi cổng trong bảng cổng, thực hiện TLS handshake có kiểm tra chứng chỉ
   theo CA của hệ thống, và kỳ vọng thành công. Sau đó thử kết nối TCP thường
   và kỳ vọng bị từ chối, rồi thử TLS với chứng chỉ client do CA khác cấp và
   cũng kỳ vọng bị từ chối.

Bắt gói tin tìm bản rõ
   Một container ``tcpdump`` gắn vào mạng compose ghi lại toàn bộ lưu lượng
   trong khi các luồng tích hợp chạy. Sau đó test tìm trong file ``.pcap`` các
   **canary** đã biết trước: tên và số CMND trong ``tbCus.csv``, số tài khoản,
   chuỗi ``-----BEGIN PRIVATE KEY``, và các khóa JSON của USK (``"AK"``,
   ``"KS"``). Chỉ cần một canary xuất hiện là test thất bại.

Quét cloud DB
   Đọc mọi cột của mọi bảng trên MySQL rồi kiểm tra hai điều: mỗi ô giải mã
   base64 được thành một blob AES-GCM đúng định dạng, và không ô nào chứa
   canary.
