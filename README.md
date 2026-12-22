# SentinelDroid (Android 10+ Security Infrastructure)

App phòng thủ hạ tầng chạy trực tiếp trên **Android 10+ (API 29–34)**, không cần root:

1. **Tường lửa DNS cục bộ (`VpnService`)**: Chặn domain mã độc, tracker, phishing heuristic, và hỗ trợ tự thêm luật chặn. Forward DNS sạch qua Quad9 (`9.9.9.9`), Cloudflare Security (`1.1.1.2`), hoặc AdGuard DNS.
2. **App Auditor (`PackageManager`)**: Phát hiện app sideload, chấm điểm rủi ro quyền nhạy cảm (Accessibility, Device Admin, Overlay, SMS, Install Packages), tính SHA-256 APK và chữ ký chứng chỉ.
3. **APK / File Static Scanner (`SAF`)**: Quét file `.apk`/archive trước khi cài — SHA-256, MD5, Shannon entropy (bắt file pack/mã hóa), soi payload ẩn trong `assets/`/`res/raw/`, bắt IOC strings (`DexClassLoader`, Telegram Bot/Discord webhook exfil, `su -c`), và tra hash trực tiếp qua **VirusTotal API v3**.
4. **Device Posture Checker**: Kiểm tra root indicators, ADB/Developer Options, chứng chỉ CA người dùng (MITM), khóa màn hình, độ cũ Security Patch, và Verified Boot + xuất báo cáo JSON.

## Cách build ra file `.apk` bằng GitHub Actions (không cần cài Android Studio)

1. Tạo một repo GitHub mới (private hoặc public).
2. Giải nén file `.zip` này rồi push toàn bộ thư mục lên nhánh `main`:
   ```bash
   git init
   git add .
   git commit -m "Initial SentinelDroid"
   git branch -M main
   git remote add origin https://github.com/<user>/<repo>.git
   git push -u origin main
   ```
3. Vào tab **Actions** trên GitHub → chọn workflow **Build SentinelDroid APK** → chờ khoảng 2–4 phút.
4. Tải artifact **`SentinelDroid-Android10+-debug-apk`** → giải nén lấy `app-debug.apk` cài lên máy Android 10+.
