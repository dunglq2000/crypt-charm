Lược đồ DAC-MACS
================

Mục này mô tả lược đồ của :cite:t:`yang2014dacmacs` đúng như cài đặt trong
:py:class:`cryptcharm.abe.MAABE`. Mỗi thuật toán ghi kèm tên phương thức tương
ứng; tên biến trong mã nguồn được đặt trong ngoặc.

Ký hiệu
-------

.. list-table::
   :header-rows: 1
   :widths: 25 45 30

   * - Ký hiệu
     - Ý nghĩa
     - Trong mã nguồn
   * - :math:`\GG, \GT, p, g, e`
     - nhóm song tuyến tính (:prf:ref:`def-pairing`)
     - ``group``, ``pair``
   * - :math:`\Hash(x)`
     - băm thuộc tính :math:`x` vào :math:`\GG`
     - ``MAABE.H``
   * - :math:`a, b`
     - khóa chủ toàn cục (CA)
     - ``GMK``
   * - :math:`u, z`
     - hai số bí mật toàn cục của người dùng
     - ``ugsk1``, ``ugsk2``
   * - :math:`\alpha, \beta, \gamma`
     - khóa bí mật của AA
     - ``SK``
   * - :math:`v_x`
     - khóa phiên bản của thuộc tính :math:`x` (bí mật của AA)
     - ``authAttrs[x]['VK']``
   * - :math:`t`
     - số ngẫu nhiên AA gán riêng cho từng người dùng
     - ``user_record['t']``
   * - :math:`\lambda_i, w_i`
     - phần chia và hệ số khôi phục (:eq:`eq-reconstruct`)
     - ``shares``, ``coeffs``

Thiết lập
---------

.. prf:algorithm:: Thiết lập toàn cục (CA) — ``setup``
   :label: alg-setup

   Chọn :math:`a, b \xleftarrow{\$} \Zp`. Công bố

   .. math:: \GPP = (g,\; g^a,\; g^b)

   và giữ :math:`\mathsf{GMK} = (a, b)`.

.. prf:algorithm:: Đăng ký người dùng (CA) — ``register_user``
   :label: alg-register

   Chọn :math:`u, z \xleftarrow{\$} \Zp`.

   * Người dùng nhận ``user_keys`` :math:`= (g^{u},\; z)`.
   * AA nhận ``user_record`` :math:`= \{\pk: g^{z},\; \sk: u\}` qua kênh an
     toàn từ CA.

   Lưu ý tên ``sk`` trong ``user_record`` không có nghĩa là "khóa bí mật của
   người dùng": đó là :math:`u`, giá trị AA cần để cấp khóa và để tính khóa cập
   nhật.

.. prf:algorithm:: Thiết lập authority (AA) — ``setup_authority``
   :label: alg-aa-setup

   Chọn :math:`\alpha, \beta, \gamma \xleftarrow{\$} \Zp`; công bố

   .. math:: \PK_{AA} = \bigl(e(g,g)^{\alpha},\; g^{\beta},\; g^{1/\beta}\bigr).

   Với mỗi thuộc tính :math:`x` do AA quản lý, chọn khóa phiên bản
   :math:`v_x \xleftarrow{\$} \Zp` và công bố khóa công khai thuộc tính

   .. math:: \PK_{1,x} = \Hash(x)^{v_x}, \qquad \PK_{2,x} = \Hash(x)^{v_x \gamma}.

   Hàm :py:func:`~cryptcharm.abe.public_authority` trả về đúng phần công khai
   này (không có :math:`\alpha, \beta, \gamma, v_x`) để gửi cho người sở hữu
   dữ liệu.

Cấp khóa
--------

.. prf:algorithm:: Cấp khóa thuộc tính (AA) — ``keygen``
   :label: alg-keygen

   Đầu vào: ``user_record`` :math:`(g^z, u)` và tập thuộc tính :math:`S`.
   Nếu người dùng chưa có :math:`t` thì chọn :math:`t \xleftarrow{\$} \Zp` và
   lưu lại. Tính

   .. math::

      K  &= g^{\alpha} \cdot g^{a u} \cdot g^{b t}, \qquad
      KS = g^{t}, \\
      AK_x &= g^{z t \beta} \cdot \Hash(x)^{v_x \beta (u + \gamma)}
      \quad \text{với mọi } x \in S.

   Lưu ý :math:`g^{au} = (g^a)^u` tính được từ :math:`\GPP` mà không cần
   :math:`a`. Nếu sau này cấp thêm thuộc tính, AA dùng lại cùng :math:`t` để
   các :math:`AK_x` mới khớp với :math:`K, KS` đã cấp.

Mã hóa
------

.. prf:algorithm:: Mã hóa (data owner) — ``encrypt``
   :label: alg-encrypt

   Đầu vào: phần tử :math:`k \in \GT` và chính sách :math:`\mathbb{A}`.
   Chọn :math:`s \xleftarrow{\$} \Zp` rồi chia :math:`s` theo
   :prf:ref:`def-tree-sharing` thành các :math:`\lambda_i`, mỗi
   :math:`\lambda_i` ứng với một lá có thuộc tính :math:`\rho(i)`. Với mỗi lá
   chọn :math:`r_i \xleftarrow{\$} \Zp` và tính

   .. math::

      C_1 &= k \cdot e(g,g)^{\alpha s}, \quad C_2 = g^{s}, \quad C_3 = g^{b s}, \\
      C_i &= g^{a \lambda_i} \cdot \Hash(\rho(i))^{-v_{\rho(i)} r_i}, \quad
      CS_i = g^{r_i}, \quad
      D_i = g^{r_i / \beta}, \quad
      DS_i = \Hash(\rho(i))^{v_{\rho(i)} \gamma r_i}.

   Mọi giá trị này tính được chỉ từ :math:`\GPP` và :math:`\PK_{AA}`:
   :math:`\Hash(\rho(i))^{v r_i} = \PK_{1}^{r_i}`, và
   :math:`\Hash(\rho(i))^{v\gamma r_i} = \PK_{2}^{r_i}`.

Giải mã
-------

.. prf:algorithm:: Giải mã (data user) — ``decrypt``
   :label: alg-decrypt

   Nếu tập thuộc tính của người dùng không thỏa chính sách thì ném
   ``PolicyNotSatisfied``. Ngược lại, lấy tập lá :math:`I` và các hệ số
   :math:`w_i`, rồi tính

   .. math::

      F &= \frac{e(C_2, K)}{e(C_3, KS)}, \\
      T_i &= e(C_i, g^{u}) \cdot e(D_i, AK_{\rho(i)}) \cdot
             e\bigl(CS_i, KS^{-z}\bigr) \cdot e(g, DS_i)^{-1}, \\
      k &= C_1 \Big/ \Bigl(F \Big/ \textstyle\prod_{i \in I} T_i^{w_i}\Bigr).

.. prf:theorem:: Tính đúng
   :label: thm-correct

   Nếu tập thuộc tính của người dùng thỏa :math:`\mathbb{A}` và khóa của họ
   cùng phiên bản với bản mã, thì :prf:ref:`alg-decrypt` trả về đúng
   :math:`k`.

.. admonition:: Chứng minh
   :class: danger, dropdown

   Theo tính song tuyến tính,

   .. math::

      F = \frac{e(g^s,\; g^{\alpha} g^{au} g^{bt})}{e(g^{bs},\; g^{t})}
        = e(g,g)^{\alpha s} \, e(g,g)^{a u s}.

   Đặt :math:`h = \Hash(\rho(i))` và :math:`v = v_{\rho(i)}`. Bốn nhân tử của
   :math:`T_i` lần lượt là

   .. math::

      e(C_i, g^u) &= e(g,g)^{a u \lambda_i} \; e(g,h)^{-v r_i u}, \\
      e(D_i, AK)  &= e\bigl(g^{r_i/\beta},\; g^{z t \beta} h^{v\beta(u+\gamma)}\bigr)
                   = e(g,g)^{r_i z t} \; e(g,h)^{r_i v (u + \gamma)}, \\
      e(CS_i, KS^{-z}) &= e(g,g)^{-r_i t z}, \\
      e(g, DS_i)^{-1} &= e(g,h)^{-v \gamma r_i}.

   Nhân lại, mọi số mũ chứa :math:`r_i` triệt tiêu, chỉ còn
   :math:`T_i = e(g,g)^{a u \lambda_i}`. Theo :eq:`eq-reconstruct`,
   :math:`\prod_{i} T_i^{w_i} = e(g,g)^{a u s}`. Do đó
   :math:`F / \prod_i T_i^{w_i} = e(g,g)^{\alpha s}` và
   :math:`C_1 / e(g,g)^{\alpha s} = k`.

.. prf:theorem:: Chống thông đồng (trực giác)
   :label: thm-collusion

   Hai người dùng :math:`A, B` không thể gộp :math:`AK_x` của nhau để giải
   một bản mã mà riêng mỗi người không giải được.

.. admonition:: Chứng minh
   :class: danger, dropdown

   Lập luận trực giác, không phải chứng minh hình thức. Trong
   :math:`T_i`, các số hạng ngẫu nhiên chỉ triệt tiêu khi :math:`AK_x` được
   sinh với **cùng** :math:`(u, z, t)` với :math:`g^u`, :math:`z` và
   :math:`KS` dùng trong phép tính. Nếu :math:`AK_x` của :math:`B` được ghép
   với khóa của :math:`A`, nhân tử :math:`e(D_i, AK)` để lại
   :math:`e(g,g)^{r_i z_B t_B}`, trong khi :math:`e(CS_i, KS^{-z})` chỉ khử
   được :math:`e(g,g)^{-r_i z_A t_A}`; tương tự với :math:`u`. Phần dư phụ
   thuộc vào :math:`r_i` ngẫu nhiên nên không loại được. Kiểm thử
   ``test_collusion_does_not_combine_keys`` kiểm tra đúng tình huống này.
   Chứng minh an toàn hình thức xem :cite:t:`yang2014dacmacs`.

Thu hồi thuộc tính
------------------

Giả sử thuộc tính :math:`x` cần bị thu hồi khỏi một số người dùng. AA chọn
khóa phiên bản mới :math:`v'_x \ne v_x`, rồi phân phát hai loại khóa cập nhật.

.. prf:algorithm:: Đổi phiên bản (AA) — ``rotate_attribute``
   :label: alg-rotate

   Chọn :math:`v' \xleftarrow{\$} \Zp \setminus \{v\}`, cập nhật
   :math:`\PK_{1,x} \leftarrow \PK_{1,x}^{v'/v}`,
   :math:`\PK_{2,x} \leftarrow \PK_{2,x}^{v'/v}`. Từ đây các bản mã **mới**
   dùng phiên bản :math:`v'`.

.. prf:algorithm:: Khóa cập nhật (AA) — ``user_update_key``, ``cloud_update_key``
   :label: alg-ukeygen

   * Cho **mỗi** người dùng **còn** quyền, với :math:`u` của người đó:

     .. math:: \UK_s = \Hash(x)^{\beta (v' - v)(u + \gamma)}.

   * Cho đám mây:

     .. math:: \UK_c = \Bigl(\frac{v'}{v},\; \frac{v - v'}{v \gamma}\Bigr).

   Phương thức ``revoke`` gọi ba bước trên một lần cho tất cả người dùng còn
   quyền. Mã nguồn cũ đổi :math:`v` sau **mỗi** lần sinh :math:`\UK_s`, nên chỉ
   một người dùng còn quyền được cập nhật đúng.

.. prf:algorithm:: Cập nhật khóa và bản mã — ``skupdate``, ``ctupdate``
   :label: alg-update

   * Người dùng còn quyền: :math:`AK_x \leftarrow AK_x \cdot \UK_s`.
   * Đám mây, với mọi lá :math:`i` có :math:`\rho(i) = x`, **kể cả các lần
     xuất hiện lặp lại** của :math:`x`:

     .. math::

        C_i \leftarrow C_i \cdot DS_i^{\,\UK_{c,2}}, \qquad
        DS_i \leftarrow DS_i^{\,\UK_{c,1}}.

.. prf:theorem:: Tính đúng của thu hồi
   :label: thm-revocation

   Sau :prf:ref:`alg-update`, người dùng còn quyền giải mã được bản mã đã cập
   nhật, còn người dùng bị thu hồi (giữ :math:`AK_x` cũ) thì không.

.. admonition:: Chứng minh
   :class: danger, dropdown

   Với :math:`h = \Hash(x)`:

   .. math::

      AK_x \cdot \UK_s
        &= g^{zt\beta} \, h^{v\beta(u+\gamma)} \, h^{\beta(v'-v)(u+\gamma)}
         = g^{zt\beta} \, h^{v'\beta(u+\gamma)}, \\
      C_i \cdot DS_i^{\UK_{c,2}}
        &= g^{a\lambda_i} \, h^{-v r_i} \, h^{v \gamma r_i \cdot \frac{v - v'}{v\gamma}}
         = g^{a\lambda_i} \, h^{-v' r_i}, \\
      DS_i^{\UK_{c,1}} &= h^{v\gamma r_i \cdot v'/v} = h^{v' \gamma r_i}.

   Như vậy khóa mới và bản mã mới đều ở phiên bản :math:`v'`, và
   :prf:ref:`thm-correct` áp dụng được. Với khóa cũ, phép tính :math:`T_i`
   để lại nhân tử :math:`e(g,h)^{r_i (u+\gamma)(v - v')} \ne 1`, nên kết quả
   là một phần tử ngẫu nhiên của :math:`\GT` chứ không phải :math:`k`.

.. important::

   * :math:`\UK_s` gắn với :math:`u` của từng người, nên người bị thu hồi
     không dùng được khóa cập nhật của người khác (kiểm thử
     ``test_update_key_is_bound_to_user``). Dù vậy, :math:`\UK_s` vẫn phải gửi
     qua kênh được xác thực tới đúng người nhận.
   * Đám mây biết :math:`\UK_c` nhưng không có :math:`AK` nào, nên không giải
     mã được.
   * Thu hồi chỉ cập nhật phần **khóa** của bản mã. Các ô dữ liệu mã hóa AES
     (xem :doc:`ma-hoa-lai`) giữ nguyên, nên người bị thu hồi nếu đã từng giải
     mã và **lưu lại** khóa nội dung của một dòng thì vẫn đọc được dòng đó cho
     tới khi dòng được mã hóa lại.
   * :cite:t:`hong2015comments` đã phân tích điểm yếu của cơ chế thu hồi trong
     DAC-MACS. Nên đọc bài này trước khi dùng lược đồ ngoài mục đích nghiên
     cứu.

Đa authority trong cài đặt hiện tại
-----------------------------------

Bài báo cho phép một bản mã dùng thuộc tính của nhiều AA. Khi đó
:math:`C_1 = k \cdot \prod_{k} e(g,g)^{\alpha_k s}` và người dùng có một cặp
:math:`(K, KS)` cho mỗi AA. Hệ thống hiện chỉ triển khai **một** AA, nên
``encrypt``/``decrypt`` nhận đúng một authority. Mở rộng sang nhiều AA không
đổi các công thức theo từng thuộc tính ở trên, chỉ thêm tích theo authority.
