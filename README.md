# SentinelDroid

**Bảo vệ Android 10+ gọn nhẹ, không quảng cáo, không theo dõi — mã nguồn mở hoàn toàn.**  
Chặn web độc hại ngay tầng DNS, quét sạch APK lạ trước khi cài, và tự cập nhật trực tiếp trong app chỉ với một lần chạm.

**[Tải ngay SentinelDroid v10.6 (APK)](https://github.com/capri-07/SentinelDroid/releases/latest)**

---

## Vì sao nên cài SentinelDroid thay vì app diệt virus nặng máy?

Phần lớn app bảo mật miễn phí trên Play Store nhồi nhét quảng cáo, đòi quyền thừa, gửi lịch sử lướt web về máy chủ riêng và làm hao pin cả ngày. **SentinelDroid** đi hướng ngược lại:

- **Không quảng cáo, không tài khoản, không thu phí ẩn**: Cài xong dùng ngay, toàn bộ luật chặn và quét file chạy cục bộ trên máy bạn.
- **Nhẹ và tiết kiệm pin**: Dùng tường lửa DNS cục bộ (`VpnService`) kèm cache thông minh — chặn tên miền lừa đảo/mã độc *trước khi* trình duyệt kịp tải trang, không phải VPN chuyển tiếp qua server nước ngoài.
- **Minh bạch tuyệt đối**: Toàn bộ mã nguồn công khai trên GitHub để bạn tự kiểm tra; từng bản APK được ký cố định và xác thực **SHA-256** trước khi cài.
- **Phòng thủ nhiều lớp trong 1 app gọn**: Tường lửa DNS + cập nhật threat feed tự động + quét APK/ZIP chuyên sâu + rà soát lỗ hổng thiết bị chuẩn OWASP MASWE + trợ lý AI Gemini phân tích rủi ro (tùy chọn).
- **Cập nhật không phiền**: Cài 1 lần duy nhất. Từ bản **v10.6**, mỗi khi có bản mới, mở app là hiện popup **Cập nhật ngay** — tự tải ngầm, tự check toàn vẹn và cài đè giữ nguyên dữ liệu.

> **Nói thẳng về giới hạn:** SentinelDroid bảo vệ rất tốt trước link lừa đảo, domain C2/mã độc và file APK rủi ro trước khi bạn cài — không thể thay thế bản vá bảo mật hệ điều hành hoặc chặn 100% thao tác tự tay cấp quyền nguy hiểm của người dùng.

## Tải về & cài đặt (30 giây)

1. Bấm vào **[GitHub Releases (Latest)](https://github.com/capri-07/SentinelDroid/releases/latest)** và tải **`SentinelDroid-v10.6.apk`**.
2. Mở file `.apk` để cài đặt (cho phép trình duyệt cài ứng dụng nếu Android hỏi).
3. Mở SentinelDroid, bật **Tường lửa DNS** là máy đã được bảo vệ ngay lập tức.

> **Lưu ý khi nâng cấp từ bản debug cũ (≤ v10.4):** Hãy gỡ bản cũ và cài lại `v10.6` đúng **1 lần duy nhất** để chuyển sang chữ ký phát hành cố định. Từ `v10.7+` trở đi bạn chỉ cần bấm nút cập nhật ngay trong app.

## Tính năng chính

- **Tường lửa DNS cục bộ (`VpnService`)**: Chặn domain độc hại/lừa đảo với DoH (mặc định Quad9 `9.9.9.9`), cache DNS LRU có TTL (`DnsCache`), cùng bộ lọc heuristic phát hiện DGA, Punycode và DNS tunneling.
- **Cập nhật mối đe dọa tự động**: Đồng bộ danh sách chặn từ URLhaus, Phishing Army, StevenBlack Hosts (`BlocklistUpdater`), luật IOC (`RemoteIocUpdater`) và cơ sở dữ liệu hash nhị phân `SentinelBloomFilter` (`SNTL v1`) qua tag `threat-db-latest`.
- **Quét file APK/ZIP & Hash**: Tính SHA-256, đo Shannon Entropy theo từng entry, 30 luật IOC chống ZIP bomb / Zip Slip / double extension, kèm tùy chọn tra cứu VirusTotal bằng API key cá nhân.
- **Kiểm tra an toàn thiết bị (OWASP MASWE)**: Rà soát 10 hạng mục bảo mật thiết bị và quyền nhạy cảm của ứng dụng đã cài, hỗ trợ mở cài đặt hoặc gỡ nhanh.
- **Trợ lý AI bảo mật (`SentinelAiAgent`)**: Tích hợp Gemini (`gemini-3.5-flash-lite`) phân tích rủi ro tổng quan hoặc file vừa quét và đề xuất nút hành động trực tiếp.
- **Cập nhật in-app an toàn**: Kiểm tra trực tiếp từ `releases/latest` (cooldown 6 giờ), đối chiếu file `.sha256` kèm theo trước khi mở trình cài đặt hệ thống qua `FileProvider` giới hạn quyền trong `cacheDir/updates/`.

## Hướng dẫn lấy & dùng Gemini API Key (tùy chọn)

Không có API key thì **mọi tính năng bảo mật của SentinelDroid vẫn hoạt động đầy đủ**. Nếu muốn bật chế độ phân tích AI chuyên sâu bằng Gemini:

### 1. Lấy API Key miễn phí từ Google AI Studio
1. Mở **[Google AI Studio — API Keys](https://www.google.com/search?q=https%3A%2F%2Faistudio.google.com%2Fapikey)** và đăng nhập bằng tài khoản Google.
2. Bấm **Create API key** → chọn project (hoặc để Google tạo mặc định).
3. Sao chép chuỗi key vừa tạo *(giữ bí mật, không chia sẻ công khai)*.

### 2. Nhập vào SentinelDroid
1. Mở app → chuyển sang tab **Hệ thống**.
2. Dán key vào ô **Gemini API Key (tùy chọn)**.
3. Bấm **Lưu Gemini API Key cục bộ**.

### 3. Cách Gemini hoạt động bên trong app
- **Kết nối trực tiếp từ máy bạn**: Khi bạn bấm chạy AI Agent ở tab **Tổng quan** hoặc **Quét file**, `SentinelAiAgent` gọi thẳng REST API của Google (`generativelanguage.googleapis.com/v1beta/models/...:generateContent`) bằng model mặc định **`gemini-3.5-flash-lite`** với **`thinkingLevel: "high"`**, không đi qua server trung gian nào.
- **Gửi gì đi?**: Chỉ gửi bản tóm tắt kết quả phân tích dạng văn bản (điểm bảo mật, các mục kiểm tra chưa đạt, thông tin app rủi ro, hash/IOC/entropy của file vừa quét). App **không** tải file APK gốc của bạn lên Gemini.
- **Kết quả & hành động 1 chạm**: Ứng dụng tự lọc phần suy luận nội bộ (`thought: true`), hiển thị kết luận ngắn gọn dễ hiểu kèm các nút xử lý nhanh như: **Bật tường lửa DNS/DoH**, **Tải Threat Feed ngay**, **Thu hồi quyền ứng dụng**, **Gỡ ứng dụng rủi ro**, hoặc **Xem cảnh báo hệ thống**.
- **Tự dự phòng an toàn**: Nếu bạn chưa nhập key, key sai (`HTTP 401/403`), hết hạn mức (`HTTP 429`), hoặc mất mạng, app sẽ tự động chuyển về bộ phân tích heuristic cục bộ ngay trên máy.

## Hướng dẫn lấy & dùng VirusTotal API Key (tùy chọn)

Không có API key thì **quét file/APK cục bộ vẫn hoạt động đầy đủ** (30 luật IOC, Shannon Entropy, `SentinelBloomFilter` và threat feed offline). Nếu muốn đối chiếu thêm mã băm (**SHA-256**) với cơ sở dữ liệu VirusTotal:

### 1. Lấy API Key miễn phí từ VirusTotal
1. Truy cập **[VirusTotal](https://www.google.com/search?q=https%3A%2F%2Fwww.virustotal.com)** → bấm **Sign up** (*Join our community*) để tạo tài khoản miễn phí.
2. Đăng nhập xong, bấm vào **ảnh đại diện / tên tài khoản** ở góc trên bên phải → chọn **API Key** (*My API key*).
3. Sao chép chuỗi API Key cá nhân *(giữ bí mật, không chia sẻ công khai hoặc commit lên GitHub)*.

### 2. Nhập vào SentinelDroid
1. Mở app → chuyển sang tab **Hệ thống**.
2. Dán key vào ô **VirusTotal API Key** rồi lưu cục bộ.

### 3. Cách VirusTotal hoạt động bên trong app
- **Kết nối trực tiếp từ máy bạn**: Khi quét file/APK hoặc tra cứu hash, app gọi thẳng REST API v3 của VirusTotal (`GET https://www.virustotal.com/api/v3/files/{sha256}`) kèm header `x-apikey`, không đi qua server trung gian nào.
- **Gửi gì đi?**: App tự tính mã băm **SHA-256** ngay trên thiết bị và **chỉ gửi chuỗi hash này** lên VirusTotal. App **không** tải file APK gốc hay dữ liệu cá nhân của bạn lên máy chủ.
- **Kết quả & kết hợp phân tích cục bộ**: Nếu mã băm tồn tại trong cơ sở dữ liệu VirusTotal, kết quả phát hiện từ các engine bảo mật được hiển thị kết hợp cùng điểm rủi ro cục bộ (30 luật IOC, Shannon Entropy, `SentinelBloomFilter` `SNTL v1`) để bạn dễ quyết định kiểm tra hay gỡ ứng dụng.
- **Giới hạn & tự dự phòng an toàn**: Gói Public API miễn phí giới hạn **4 yêu cầu/phút** và **500 yêu cầu/ngày** (chỉ dùng cho mục đích cá nhân, phi thương mại). Key chỉ lưu cục bộ trong `SharedPreferences`. Nếu chưa nhập key, key sai, hết hạn mức (`HTTP 429`), hoặc mất mạng, app vẫn hoàn tất quét cục bộ bình thường.

## Kiểm tra tính toàn vẹn APK (tùy chọn)

Mỗi bản release đều kèm file `SentinelDroid-v*.apk.sha256`. Nếu muốn tự đối chiếu trước khi cài:

```bash
sha256sum -c SentinelDroid-v10.6.apk.sha256
```

## Quyền riêng tư & API Key

- SentinelDroid **không** thu thập hay gửi dữ liệu cá nhân về server trung gian.
- Key VirusTotal và Gemini do người dùng tự nhập và chỉ lưu cục bộ trong `SharedPreferences` trên thiết bị.
- Mã nguồn được công khai để kiểm tra; không chứa API key hay file keystore phát hành.

## Tự build từ mã nguồn

Dự án dùng **JDK 17**, **Android SDK 34** và **Gradle 8.7** (CI cấu hình sẵn trong `.github/workflows/`):

```bash
gradle assembleDebug --no-daemon
```
