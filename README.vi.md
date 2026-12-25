<div align="center">
  <img src="assets/store-listing-300.png" width="96" alt="Logo hproxee">
  <h1>hproxee</h1>
  <p><b>Phần mềm điều hướng proxy theo luật cho Windows và macOS, viết bằng Rust.</b><br>
  Cho bất kỳ chương trình nào đi qua proxy SOCKS hoặc HTTP, kể cả khi nó không có phần cài đặt proxy.</p>
  <p><a href="README.md">English</a> | Tiếng Việt</p>
  <img src="assets/screenshot.png" width="800" alt="Tab Rules của hproxee">
</div>

## Tính năng

- **Luật theo chương trình, host và cổng.** Mỗi kết nối có thể đi thẳng, qua proxy, qua chuỗi proxy, hoặc bị chặn.
- **Loại proxy:** SOCKS4, SOCKS4A, SOCKS5, HTTPS (CONNECT) và HTTP thường, có đăng nhập bằng user/password.
- **Chuỗi proxy:** nối tiếp nhiều proxy, tự chuyển khi có proxy hỏng, hoặc cân bằng tải.
- **DNS qua proxy**, để tên miền không bị tra từ máy của bạn.
- **Xem trực tiếp** kết nối, băng thông và lỗi, kèm công cụ kiểm tra proxy từng bước.
- **Chế độ proxy cục bộ:** proxy SOCKS/HTTP ở 127.0.0.1 dùng cùng bộ luật, không cần quyền admin.
- **Chạy nền gọn gàng:** đóng cửa sổ thì app vẫn chạy, có icon cạnh đồng hồ hoặc trên thanh menu.
- **Tự mở khi đăng nhập** nếu bạn bật. Trên Windows không hỏi quyền admin mỗi lần; macOS thì hỏi mật khẩu.
- **Không âm thầm rò rỉ:** proxy lỗi thì kết nối báo lỗi, không tự đi thẳng trừ khi bạn cho phép.

## Cài đặt

**Windows:** tải file `.msi` ở [Releases](https://github.com/huynhhh/hproxee/releases). Chỉ cần Windows 10 hoặc 11 bản 64-bit, không phải cài thêm .NET hay Visual C++.

Bộ cài chưa được ký số nên Windows SmartScreen sẽ cảnh báo. Nếu muốn, bạn có thể [tự build](#tự-build).

**macOS:** tải file `.dmg`, mở ra rồi kéo hproxee vào Applications. Cần macOS 11 trở lên, chạy được trên cả Apple Silicon và Intel. App chưa được ký bằng chứng chỉ của Apple nên macOS không cho mở lần đầu: vào **System Settings > Privacy & Security** rồi chọn **Open Anyway**.

## Bắt đầu nhanh

1. Tab **Proxies**: thêm proxy rồi bấm **Check**.
2. Tab **Rules**: thêm luật, ví dụ chương trình `chrome.exe` với hành động là proxy của bạn. Mặc định mọi thứ khác đi thẳng.
   Trên macOS hãy ghi `curl`, hoặc `/Applications/Slack.app/*` cho mọi thứ bên trong một app.
3. Bấm **Start as administrator**, rồi bấm **Start** ở cửa sổ mới. Trên macOS thì bấm **Start** rồi nhập mật khẩu.
4. Mở lại chương trình cần đi qua proxy. Kết nối đã mở từ trước không được chuyển.

Đóng cửa sổ thì hproxee vẫn chạy, có icon cạnh đồng hồ. Muốn tắt hẳn thì bấm chuột phải vào icon, chọn **Exit**.

Muốn hproxee chạy cùng Windows thì mở app bằng quyền admin rồi bật trong **Settings**.

Có cả bản dòng lệnh, gõ `hproxee-cli` để xem các lệnh. Trên macOS nó nằm ở `/Applications/hproxee.app/Contents/MacOS/hproxee-cli`.

## Cách hoạt động

```
chương trình ──> Windows ──> driver WinDivert ──> hproxee (luật) ──┬──> proxy hoặc chuỗi ──> internet
                                                                   ├──> đi thẳng
                                                                   └──> chặn
```

hproxee bắt từng kết nối TCP mới đi ra, tìm xem chương trình nào tạo ra nó, rồi áp dụng luật đầu tiên khớp.

Toàn bộ code của hproxee viết bằng Rust: giao diện ([egui](https://github.com/emilk/egui)), xử lý gói tin, giao thức proxy và phần mạng bất đồng bộ ([Tokio](https://tokio.rs)). Phần duy nhất không phải Rust là [WinDivert](https://github.com/basil00/WinDivert), vì Windows chỉ cho kernel driver đã ký chuyển hướng traffic của chương trình khác.

### Trên macOS

```
chương trình ──> macOS ──> pf (bộ lọc gói tin) ──> hproxee (luật) ──┬──> proxy hoặc chuỗi ──> internet
                                                        │           ├──> đi thẳng
                              helper (quyền admin) <────┘           └──> chặn
```

macOS có sẵn bộ lọc gói tin pf nên không cần driver. Chỉ một helper nhỏ chạy bằng quyền admin: nó nạp luật pf, tìm xem chương trình nào tạo ra kết nối, và gỡ luật khi hproxee tắt hoặc bị treo. Nếu chính helper cũng bị tắt ngang và mạng không chạy, hãy gõ `sudo /Applications/hproxee.app/Contents/MacOS/hproxee-cli cleanup` hoặc khởi động lại máy.

pf không phân biệt được chương trình, nên có vài điểm khác Windows:

- Kết nối đi thẳng cũng chạy qua hproxee và hiện trong tab **Connections**.
- Chương trình bị chặn sẽ thấy kết nối mở rồi đóng ngay, thay vì bị từ chối.
- Chặn QUIC và chỉ dùng IPv4 áp dụng cho mọi chương trình trong lúc chuyển hướng, trừ khi mọi luật đều là Direct.
- Kết nối TCP tới địa chỉ IPv6 link-local (`fe80::`) không bao giờ bị chuyển hướng. DNS server ở địa chỉ loại này bị từ chối khi có rule theo tên miền hoặc khi DNS đi qua proxy; macOS sẽ hỏi các DNS server khác.
- Khi có rule theo tên miền hoặc DNS đi qua proxy, macOS không được dùng DNS mã hoá, vốn được tự động bật với các server như `8.8.8.8`. Để làm vậy, **Start** khởi động lại dịch vụ DNS của macOS, có thể làm AirDrop và AirPlay gián đoạn chốc lát. Nếu máy có configuration profile bắt buộc DNS mã hoá thì khi đó không tra được tên miền.

## Có an toàn không?

Một phần mềm xin quyền admin và chuyển hướng traffic thì đáng được hỏi câu này.

- **Vì sao cần admin?** Trên Windows, chỉ để nạp driver và thêm một luật tường lửa. Trên macOS, chỉ cho helper nói ở trên. Helper là một file bên trong app, nên hãy để hproxee trong Applications và đừng nhập mật khẩu cho bản bạn không tin. Chế độ proxy cục bộ không cần quyền này.
- **Có gửi gì về không?** Không. Không tài khoản, không thống kê, không kiểm tra cập nhật.
- **Mật khẩu để ở đâu?** Trong file profile, được Windows mã hoá cho riêng tài khoản của bạn. Trên macOS, khoá mã hoá nằm trong Keychain.
- **Vì sao antivirus có thể cảnh báo?** Trên Windows, chương trình nào cũng dùng được WinDivert, kể cả chương trình xấu, nên một số antivirus đánh dấu nó. Một số game chống gian lận cũng chặn.

Máy chủ proxy vẫn thấy bạn kết nối tới đâu. Bản thân hproxee không mã hoá traffic.

## Khi nào không nên dùng

- **Cần UDP qua proxy** (phần lớn game, gọi thoại). hproxee chỉ chuyển hướng TCP. QUIC bị chặn với chương trình đi proxy để trình duyệt chuyển sang TCP.
- **Proxy cần đăng nhập NTLM hoặc Kerberos.** Chưa hỗ trợ.
- **Cần chạy dạng Windows service**, trước khi có người đăng nhập. Chưa có.
- **Dùng Linux.** Chỉ có bản Windows và macOS.

## Cần biết

- Mặc định traffic qua proxy chỉ dùng IPv4, vì nhiều proxy và SSH tunnel không tới được IPv6. Có thể đổi trong **Settings**.
- Khi bật DNS qua proxy, chương trình nhận địa chỉ tạm (`198.18.x.x`). Chương trình UDP cần tra tên miền sẽ không chạy ở chế độ này.
- Đừng chạy cùng lúc với phần mềm chuyển hướng traffic khác như Proxifier.

## Tự build

Cần có [Rust](https://rustup.rs) và Visual Studio C++ build tools kèm Windows SDK.

```powershell
git clone https://github.com/huynhhh/hproxee
cd hproxee
powershell -ExecutionPolicy Bypass -File .\build.ps1   # chương trình nằm trong .\dist
cargo test                                             # không cần quyền admin
```

`installer\build-installers.ps1` tạo file MSI và gói Microsoft Store.

Trên macOS cần [Rust](https://rustup.rs) với cả hai target, và bộ công cụ dòng lệnh của Apple (`xcode-select --install`):

```bash
rustup target add aarch64-apple-darwin x86_64-apple-darwin
installer/build-dmg.sh   # file dmg nằm trong release/
cargo test               # không cần quyền admin
```

## Tác giả

Huỳnh Hải Huỳnh và Claude. Gặp lỗi hoặc có ý tưởng? [Mở issue](https://github.com/huynhhh/hproxee/issues).

## Giấy phép

hproxee miễn phí và mã nguồn mở theo [giấy phép MIT](LICENSE). Bạn được dùng, sửa và chia sẻ thoải mái, kể cả cho công việc.

### Phần mềm bên thứ ba

WinDivert 2.2.2 của basil00 được đính kèm nguyên bản theo giấy phép LGPLv3 hoặc GPLv2 ([giấy phép](vendor/windivert/LICENSE), [source](https://github.com/basil00/WinDivert/tree/v2.2.2)).

Giấy phép của các thư viện Rust nằm trong `THIRD-PARTY-LICENSES.txt`, cùng thư mục với app đã cài.

hproxee không liên quan tới Proxifier hay chủ sở hữu của Proxifier.
