Kiểm thử
========

Trước đây việc kiểm thử được làm bằng tay với ``pwntools``: kết nối tới từng
cổng, gửi dữ liệu, rồi nhìn để đoán dữ liệu đi qua là bản rõ hay bản mã. Bộ
kiểm thử mới chạy tự động hoàn toàn:

.. code-block:: console

   $ make test          # unit + tích hợp, trong Docker
   $ make test-local    # như trên, nếu máy có Charm
   $ make compose-test  # giai đoạn 3: docker compose thật + bắt gói tin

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
   * - ``test_capture.py``
     - Bộ phân tích pcap của giai đoạn 3 trên pcap tổng hợp: nhận ra phiên
       TLS 1.3 (kể cả HelloRetryRequest), báo vi phạm khi server chọn TLS 1.2,
       trả lời bằng bản rõ hoặc gửi handshake không mã hóa sau ServerHello;
       ráp lại đoạn TCP đảo thứ tự, trùng, chồng lấn; tìm secret bị cắt giữa
       hai gói hoặc ở dạng base64/hex/UTF-16.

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

Test trên ``docker compose`` và bắt gói tin (``tests/compose``)
-----------------------------------------------------------------

``make compose-test`` (``scripts/compose_test.sh``) chạy hệ thống thật từ
image Docker, dùng project compose riêng ``crypt-charm-test``, nên không đụng
tới stack phát triển. ``docker-compose.test.yml`` thêm hai container:

``sniffer``
   ``tcpdump`` trên bridge ``cctest0`` của mạng compose (``network_mode:
   host``). Mọi service chờ sniffer sẵn sàng rồi mới khởi động, nên file pcap
   chứa mọi phiên TCP, kể cả enroll.

``tester``
   pytest với định danh riêng ``tester``: chứng chỉ hợp lệ nhưng không được
   service nào cấp quyền. Container này gắn các volume ở chế độ chỉ đọc để
   kiểm tra dữ liệu lưu trữ.

Script tạo secret mới cho mỗi lần chạy, cùng một **canary**: chuỗi ngẫu nhiên
được chèn làm dòng đầu của bảng ``Bank``. Sau đó script chạy ba bước:

.. list-table::
   :header-rows: 1
   :widths: 22 78

   * - Bước
     - Kiểm tra
   * - ``test_live.py``
     - Trên cả 7 cổng: TLS 1.3, chứng chỉ đúng tên service, TLS 1.2 bị từ
       chối, probe bản rõ (chứa một marker) không được trả lời; các cổng
       service đòi chứng chỉ client. ``tester`` bị từ chối ở mọi thao tác.
       Owner mã hóa ``Bank``; ``admin`` và ``manager`` đọc được canary,
       ``user`` không. Canary có trong CSDL nguồn nhưng không có trong
       volume của cloud, attr-auth, log-node.
   * - ``attr_auth revoke admin HEAD-DIRECTOR``
     - Chạy trong container attr-auth bằng ``docker compose exec``.
   * - ``test_after_revoke.py``
     - ``admin`` mất quyền; ``manager`` vẫn đọc được; mọi dòng trên cloud
       mang phiên bản mới; log ghi đúng peer; mã hóa lại sau thu hồi vẫn giữ
       đúng quyền.
   * - ``test_capture.py``
     - Dừng stack rồi dừng sniffer, sau đó phân tích ``stack.pcap``
       (``tests/compose/capture.py``, chỉ dùng thư viện chuẩn).

Bộ phân tích ráp lại từng phiên TCP theo hai chiều, rồi đọc lớp record TLS để
xếp phiên vào một trong bốn loại:

``tls1.3``
   ServerHello chọn ``0x0304`` (extension ``supported_versions``); sau đó hai
   bên chỉ gửi record mã hóa (application data, alert, change_cipher_spec).
``refused``
   Server không gửi handshake: im lặng hoặc chỉ gửi alert. Đây là kết cục của
   probe bản rõ và của ClientHello TLS 1.2.
``empty``
   Không có payload, ví dụ kết nối bị RST khi service chưa lắng nghe.
``violation``
   Mọi trường hợp khác.

Điều kiện đạt:

* Không có phiên ``violation``.
* Cổng nào cũng có phiên TLS 1.3 mang dữ liệu.
* Có phiên giữa các service với nhau, không chỉ từ ``tester``.
* Mỗi cổng có đúng hai luồng chứa marker của probe, và cả hai đều
  ``refused``. Đây là đối chứng dương: dữ liệu bản rõ gửi cố ý thì *thấy
  được* trong pcap, nên nếu có rò rỉ thì cũng sẽ thấy.
* Canary, mọi mật khẩu, secret key của web và token enroll đều không xuất
  hiện trên đường truyền, ở cả dạng thô, UTF-16, hex và base64, trong từng
  gói lẫn trong luồng đã ráp.

Một lần chạy (khoảng 40 giây) có khoảng 2800 gói trong 169 phiên. Mỗi container
bị giới hạn RAM (service 512 MiB, sniffer 256 MiB, tester 1 GiB); thực tế cả
stack dùng khoảng 150 MiB. Kết quả nằm trong ``.compose-test/`` (``env``,
``capture/stack.pcap``, ``logs.txt``, ``stats.txt``).
