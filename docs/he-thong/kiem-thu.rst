Kiểm thử
========

Trước đây việc kiểm thử được làm bằng tay với ``pwntools``: kết nối tới từng
cổng, gửi dữ liệu, rồi nhìn để đoán dữ liệu đi qua là bản rõ hay bản mã. Bộ
kiểm thử mới chạy tự động hoàn toàn:

.. code-block:: console

   $ make test          # trong Docker
   $ make test-local    # nếu máy có Charm

Unit test (``tests/unit``)
--------------------------

.. list-table::
   :header-rows: 1
   :widths: 25 75

   * - File
     - Kiểm tra
   * - ``test_maabe.py``
     - :prf:ref:`thm-correct`; từ chối người không đủ thuộc tính; chống thông
       đồng; thuộc tính lặp lại trong chính sách; thu hồi với nhiều người còn
       quyền (:prf:ref:`thm-revocation`); :math:`\UK_s` gắn với từng người.
   * - ``test_serialization.py``
     - Round-trip mọi đối tượng; phần công khai của authority không chứa bí
       mật.
   * - ``test_hybrid.py``
     - Mã hóa/giải mã một dòng; không có bản rõ; phát hiện hoán đổi ô hoặc
       chuyển bảng; cập nhật có phiên bản: lũy đẳng, không đụng dòng mới, và
       một test ghi lại việc cập nhật vô điều kiện (cách cũ) làm hỏng dữ liệu.
   * - ``test_aes_gcm.py``, ``test_pki.py``
     - AEAD; chứng chỉ, CSR không xin được quyền CA.
   * - ``test_net.py``
     - TLS 1.3 được thương lượng; client TLS 1.2 và server TLS 1.2 bị từ
       chối; TCP thường không nhận được phản hồi; thiếu chứng chỉ client,
       chứng chỉ của CA khác, sai hostname đều bị từ chối; phân quyền theo
       peer; lỗi nội bộ không bị lộ; frame quá lớn bị từ chối.

Test tích hợp (``tests/integration``)
-------------------------------------

Dựng **toàn bộ hệ thống** trong một process bằng ``devstack``. Các service
vẫn nói chuyện với nhau qua socket TLS 1.3 mTLS thật, dùng bộ dữ liệu ngân
hàng thu nhỏ.

``test_stack.py``
   * Owner mã hóa, ``admin`` đọc lại đúng từng ô so với CSDL nguồn; ``user``
     (không có thuộc tính địa bàn) không đọc được dòng nào.
   * File SQLite của cloud không chứa tên, số CMND hay email nào.
   * Thu hồi end-to-end: người bị thu hồi mất quyền ngay; người còn quyền vẫn
     đọc được, kể cả qua hai lần thu hồi liên tiếp; bảng mã hóa *sau* khi thu
     hồi đọc được bằng khóa mới.
   * Phân quyền: bảy tổ hợp (peer, thao tác) bị cấm, ví dụ data-user gọi
     ``put_table``; AA bỏ qua thuộc tính do client tự khai; khóa công khai
     không chứa ``VK``; enroll với token sai hoặc CN sai bị từ chối.
   * **Trên mọi cổng của hệ thống**: thương lượng ra ``TLSv1.3``; client
     TLS 1.2 bị từ chối; TCP thường không nhận được phản hồi; các cổng service
     đòi chứng chỉ client.
   * log-node ghi đúng tên peer đã xác thực.

``test_web.py``
   Bắt buộc đăng nhập; sai mật khẩu; cờ cookie; luồng mã hóa trên web owner
   và xem bảng trên web data-user (hiện "không có quyền" cho dòng không được
   đọc); từ chối bảng ngoài whitelist; HTTPS thật chỉ chấp nhận TLS 1.3.

Giai đoạn 3 (dự kiến)
---------------------

* Chạy bộ test tích hợp trên ``docker compose`` (cùng các bước, đổi hostname).
* **Bắt gói tin**: một container ``tcpdump`` gắn vào mạng compose ghi lại lưu
  lượng trong khi chạy các luồng, rồi test tìm trong ``.pcap`` các canary (tên
  khách hàng, số CMND, ``-----BEGIN PRIVATE KEY``, ``"AK"``). Đồng thời kiểm
  tra mọi luồng TCP trong pcap đều bắt đầu bằng TLS 1.3 handshake.
