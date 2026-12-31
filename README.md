# SentinelDroid v12.3 — Calm Precision Liquid Glass

**Bảo vệ Android 10+ gọn nhẹ, dễ dùng, không quảng cáo, không theo dõi — mã nguồn mở hoàn toàn.**  
Giao diện **Calm Precision Liquid Glass** tinh gọn với hệ chuyển động lò xo tập trung (`SentinelMotion`), tự động yêu cầu cập nhật ứng dụng mỗi khi có bản phát hành mới (xác thực SHA-256), tường lửa **VPN Dual-Stack + DoH RFC 8484 Keep-Alive**, chặn quảng cáo/tracker đa tầng, quét APK/chứng chỉ chuyên sâu và **AI Security Agent 3.0**.

**[Tải ngay SentinelDroid v12.3 (APK)](https://github.com/capri-07/SentinelDroid/releases/latest)**

---

## Điểm nổi bật trên v12.3

### 1. Giao diện & Hệ chuyển động Calm Precision Liquid Glass (Android 10–14)
- **Hệ token vật lý tập trung (`SentinelMotion`)**: 3 lò xo (`tactile`, `snappy`, `fluid`), đường cong vào `cubic-bezier(0.22, 1, 0.36, 1)`, chiều thoát nhanh hơn 30%, ngắt giữa chừng 100%, phản hồi rung Haptic Android và bộ đếm số `tabular-nums` (`tnum`) không giật chữ.
- **Phân tầng kính theo API & Tiết kiệm pin**: GPU `RenderEffect` blur tự bật trên Android 12+ (RAM thường, không Battery Saver) và tự hạ về kính tối mờ độ tương phản cao + viền quang học `1px` trên Android 10–11; tạm dừng mọi vòng lặp nền khi xuống nền/tắt màn hình và tự chuyển sang cross-fade `120ms` khi bật Reduced Motion.
- **Biên đạo nhất quán toàn app**: Lõi DoH Hero nén `0.96` + tia khúc xạ chéo 1 lần + vòng thở nền `3.5s`, thanh dock kính trượt thuần GPU `graphicsLayer`, Popover nở từ gốc kích hoạt, AI Reasoning Bottom Sheet kéo đóng dự phóng vận tốc + đàn hồi rubber-band, dải quét khúc xạ APK IOC/Bloom và Nhật ký DNS giữ nguyên vị trí cuộn của người dùng.

### 2. DoH / DNS thế hệ mới
- **HTTP/2 & TLS Keep-Alive Pooling**: Tái sử dụng kết nối DoH ổn định, kết hợp **Single-Flight Request Coalescing** gộp các truy vấn DNS trùng đồng thời giúp giảm độ trễ mạnh.
- **DoH Strict Mode (Anti-Downgrade)**: Tùy chọn cấm hạ cấp xuống UDP cổng 53 không mã hóa nếu nhà mạng bóp HTTPS; ưu tiên Serve-Stale Cache và trả `SERVFAIL` sạch.
- **Đo độ trễ tất cả máy chủ DoH song song (`Đo tất cả`)**: Chấm điểm toàn bộ preset (Quad9, Cloudflare Security, AdGuard, Mullvad, ControlD, Google...) và chuyển sang máy chủ nhanh nhất chỉ với 1 chạm.
- **DNSSEC AD Telemetry + Negative Cache**: Theo dõi bản ghi xác thực DNSSEC, mở rộng LRU Cache lên 2.048 mục kèm RFC 2308 Negative Cache (NXDOMAIN/NODATA).
- **CNAME Anti-Cloaking & DNS Rebinding chuẩn xác**: Phân biệt rõ khối chặn `0.0.0.0` / `::` của upstream DNS với tấn công DNS Rebinding thật sự (`10/8`, `127/8`, `192.168/16`, `fc00::/7`), kèm chặn truy vấn `DNS ANY` (QTYPE 255).

### 3. VPN cục bộ & Quick Settings Tile
- **Dual-Stack IPv4/IPv6 TUN** + `setMetered(false)` (không đánh nhầm mạng Wi-Fi là tính phí) + tự xử lý `onRevoke()`.
- **NetworkCallback thông minh**: Tự động phát hiện chuyển mạng Wi-Fi ↔ 4G/5G và đặt lại DoH Circuit Breaker tức thì.
- **Quick Settings Tile (`Liquid Shield`)**: Bật/tắt tường lửa ngay trên thanh trạng thái Android.
- **Tạm nghỉ lọc QC 5 phút**: Tạm mở quảng cáo 5 phút từ thông báo hoặc màn hình chính (vẫn giữ DoH & chặn mã độc) rồi tự động bật lại.
- **Split-Tunneling có tìm kiếm**: Tìm và chọn bất kỳ ứng dụng nào để đi thẳng không qua VPN.

### 4. Chặn quảng cáo, Tracker & Lá chắn Gia đình
- **Tách riêng 4 lớp lọc**: Quảng cáo Web/In-App + DoH Canary (`use-application-dns.net`, `mask.icloud.com`), OEM Telemetry & SDK (ColorOS/OPPO/Realme/MIUI/Samsung/AppsFlyer/Adjust), Pixel Mạng XH & Session Replay (Hotjar/Clarity/FullStory), và **Lá chắn Gia đình** (cờ bạc/18+).
- **Tải Feed song song nén GZIP**: Giảm ~75% băng thông tải OISD Small, AdGuard DNS, HaGeZi Multi Light, URLhaus, Phishing Army & StevenBlack.
- **Blacklist/Whitelist nâng cao**: Hỗ trợ dán nhiều domain cùng lúc, hỗ trợ luật từ khóa `kw:từ_khóa`, và lưu **thống kê tích lũy xuyên phiên**.

### 5. Quét APK, Kiểm toán App & Tư thế thiết bị 14 lớp
- **Giải phẫu APK chuyên sâu**: Kiểm tra **Magic Header Spoofing**, **Chứng chỉ X.509** (phát hiện khóa `Android Debug`), lỗ hổng **Janus (CVE-2017-13156)**, nhận diện **Framework** (Flutter/React Native/Unity/Native/Kotlin), **16 bộ Packer**, **72 luật YARA-style IOC** (`ioc_rules.json` v3), **OWASP MASTG v2**, **Bloom DB O(k)** và đối chiếu **VirusTotal SHA-256**.
- **Trích xuất Tên miền nhúng trong APK**: Đối chiếu chéo với Blocklist và **1 chạm chặn ngay toàn bộ domain khả nghi lên Tường lửa VPN**.
- **Kiểm toán Ứng dụng thông minh**: Phân biệt **quyền nhạy cảm ĐÃ ĐƯỢC CẤP thực tế (`[ĐÃ CẤP]`)** vs chỉ khai báo, phát hiện **app ẩn biểu tượng Launcher**, **chứng chỉ Debug**, và hỗ trợ **Quét sâu hàng loạt** các app rủi ro/sideload.
- **14 lớp Tư thế thiết bị**: Bổ sung kiểm tra **Device Admin bên thứ ba**, **Proxy HTTP hệ thống (MITM)** và **Gỡ lỗi không dây (ADB Wi-Fi)**.

### 6. AI Security Agent 3.0
- **Gemini 2.5 Flash / Pro / Lite + Offline Expert 3.0**: Sửa dứt điểm lỗi model preview cũ, hỗ trợ `thinkingBudget`, chuỗi fallback 3 tầng tự động và nút **Test Key** trực tiếp ở mục Hệ thống.
- **Hội thoại nhiều lượt (Multi-Turn Q&A)**: Nhớ ngữ cảnh hội thoại, hiểu câu hỏi đích danh theo tên ứng dụng trên máy hoặc tên miền trong DNS log.
- **MITRE ATT&CK Mobile v15 + Playbook P0/P1/P2 + Gia cố 1 chạm (`Auto-Harden`)**: Đối chiếu chéo APK ↔ DNS ↔ App ↔ Posture và đề xuất hành động xử lý trực tiếp.

---

## Cài đặt & Cập nhật

1. Tải **`SentinelDroid-v12.3.apk`** tại **[GitHub Releases (Latest)](https://github.com/capri-07/SentinelDroid/releases/latest)**.
2. Mở file APK để cài đặt (hoặc bấm **Cập nhật ngay** trực tiếp trong app nếu bạn đang dùng từ `v10.6+`). Từ bản **`v12.2`**, mỗi khi phát hành phiên bản mới (cập nhật `version.json` và/hoặc đẩy tag `v*`), tất cả người dùng mở app lên sẽ được yêu cầu cập nhật ngay lập tức kèm kiểm tra SHA-256.
3. Kiểm tra toàn vẹn SHA-256 (tùy chọn):
   ```bash
   sha256sum -c SentinelDroid-v12.3.apk.sha256
   ```

## Quyền riêng tư & Tự build

- Không thu thập hay gửi dữ liệu cá nhân về server trung gian.
- VirusTotal chỉ nhận chuỗi băm **SHA-256** (không tải file APK lên). Key Gemini & VirusTotal chỉ lưu cục bộ trong `SharedPreferences`.
- Dự án sử dụng **JDK 17**, **Android SDK 34** và **Gradle 8.7** (CI cấu hình sẵn trong `.github/workflows/`):
  ```bash
  gradle assembleDebug testDebugUnitTest --no-daemon
  ```
