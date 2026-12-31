package com.sentineldroid.security.scanner

import android.content.Context
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import android.net.Uri
import android.os.Build
import android.provider.OpenableColumns
import com.sentineldroid.security.vpn.ThreatBlocklist
import org.json.JSONObject
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.FileOutputStream
import java.io.RandomAccessFile
import java.net.HttpURLConnection
import java.net.URL
import java.security.MessageDigest
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.util.zip.ZipInputStream
import kotlin.math.ln

data class FileScanResult(
    val fileName: String,
    val fileSizeBytes: Long,
    val sha256: String,
    val sha1: String,
    val md5: String,
    val entropy: Double,
    val isApkOrZip: Boolean,
    val packageName: String?,
    val versionName: String?,
    val declaredPermissions: List<String>,
    val suspiciousEntries: List<String>,
    val iocFindings: List<String>,
    val riskScore: Int,
    val riskLevel: RiskLevel,
    val virusTotalSummary: String? = null,
    val signatureHit: String? = null,
    val owaspFindings: List<String> = emptyList(),
    val dexCount: Int = 0,
    val nativeLibs: List<String> = emptyList(),
    val packerDetected: String? = null,
    val manifestFlags: List<String> = emptyList(),
    val extractedDomains: List<String> = emptyList(),
    val flaggedDomains: List<Pair<String, String>> = emptyList(),
    val certSubject: String? = null,
    val certSha256: String? = null,
    val isDebugCert: Boolean = false,
    val detectedFramework: String? = null,
    val magicMismatch: String? = null,
    val isJanusVulnerable: Boolean = false
)

object ApkFileScanner {
    private const val MAX_ZIP_ENTRIES = 12_000
    private const val MAX_TOTAL_INSPECTED_BYTES = 24L * 1024 * 1024
    private const val MAX_ENTRY_INSPECT_BYTES = 4 * 1024 * 1024
    private const val HIGH_ASSET_ENTROPY_THRESHOLD = 7.45

    private val suspiciousAssetExt = listOf(".sh", ".elf", ".jar", ".dex", ".apk", ".bin", ".payload", ".so")
    private val disguisedDoubleExtRegex = Regex("\\.(jpg|jpeg|png|webp|gif|pdf|txt|mp3|mp4|doc|docx)\\.(apk|dex|sh|elf|jar|bin)$")
    private val embeddedUrlRegex = Regex("https?://([a-zA-Z0-9-]+(?:\\.[a-zA-Z0-9-]+)+)(?:[:/\"'\\s]|$)")

    private val benignSchemaDomains = setOf(
        "schemas.android.com",
        "www.w3.org",
        "w3.org",
        "ns.adobe.com",
        "www.apache.org",
        "apache.org",
        "xmlpull.org",
        "example.com",
        "www.example.com",
        "localhost.localdomain",
        "java.sun.com",
        "purl.org",
        "opensource.org",
        "creativecommons.org",
        "developer.android.com"
    )

    private val knownPackerMarkers = listOf(
        "libjiagu" to "Qihoo 360 Jiagu Packer",
        "libsecneo" to "SecNeo / Bangcle Packer",
        "libbangcle" to "Bangcle Enterprise Packer",
        "libdexhelper" to "Bangcle DexHelper Packer",
        "libshella" to "Tencent Legu Packer",
        "libtup" to "Tencent Packer",
        "libexec.so" to "IJiami Packer",
        "libexecmain.so" to "IJiami Packer",
        "libbaiduprotect" to "Baidu APK Protector",
        "libapkprotect" to "APKProtect Obfuscator",
        "libdexprotector" to "Licel DexProtector",
        "libnqshield" to "NetQin Shield Packer",
        "libmobisec" to "Alibaba MobiSec Packer",
        "libegis" to "Tongfudun Egis Packer",
        "libnesec" to "NetEase Packer",
        "libprotectclass" to "ProtectClass Packer"
    )

    @Volatile
    private var remoteIocSignatures: List<Pair<String, String>> = emptyList()

    fun replaceRemoteIocRules(rules: List<Pair<String, String>>) {
        remoteIocSignatures = rules
    }

    fun getActiveSignatures(): List<Pair<String, String>> {
        val remote = remoteIocSignatures
        if (remote.isEmpty()) return iocSignatures
        val merged = LinkedHashMap<String, String>(iocSignatures.size + remote.size)
        for ((needle, desc) in iocSignatures) merged[needle] = desc
        for ((needle, desc) in remote) merged[needle] = desc
        return merged.entries.map { it.key to it.value }
    }

    fun activeRuleCount(): Int = getActiveSignatures().size

    // Synced with ioc_rules.json v3 (72 built-in YARA-style static IOC rules)
    private val iocSignatures = listOf(
        "DexClassLoader" to "[Evasion] Nạp code động (DexClassLoader)",
        "InMemoryDexClassLoader" to "[Evasion] Nạp mã độc trực tiếp trên RAM (InMemoryDexClassLoader)",
        "PathClassLoader" to "[Evasion] Nạp thư viện động (PathClassLoader)",
        "DelegateLastClassLoader" to "[Evasion] Nạp class ưu tiên payload ngoài (DelegateLastClassLoader)",
        "memfd_create" to "[Evasion] Thực thi ELF không chạm đĩa (memfd_create fileless)",
        "Base64.decode" to "[Evasion] Giải mã chuỗi ẩn Base64",
        "Cipher.getInstance(\"AES" to "[Crypto] Giải mã/mã hóa khối AES (kiểm tra packer/ransomware)",
        "frida-server" to "[Anti-Analysis] Dò tìm công cụ phân tích động Frida",
        "XposedBridge" to "[Hook] Tham chiếu framework tiêm mã Xposed/LSPosed",
        "TracerPid" to "[Anti-Debug] Kiểm tra tiến trình bị attach debugger (TracerPid)",
        "ro.kernel.qemu" to "[Anti-VM] Phát hiện máy ảo / sandbox phân tích mã độc",
        "api.telegram.org/bot" to "[Exfil] Tuồn dữ liệu qua Telegram Bot API",
        "discord.com/api/webhooks" to "[Exfil] Tuồn dữ liệu qua Discord Webhook",
        "discordapp.com/api/webhooks" to "[Exfil] Tuồn dữ liệu qua Discord Webhook (legacy)",
        "hooks.slack.com/services" to "[Exfil] Tuồn dữ liệu qua Slack Incoming Webhook",
        "ngrok.io" to "[C2] Đường hầm điều khiển ngrok.io",
        "ngrok-free.app" to "[C2] Đường hầm điều khiển ngrok-free.app",
        "trycloudflare.com" to "[C2] Đường hầm động trycloudflare.com",
        "serveo.net" to "[C2] Đường hầm ngược serveo.net",
        "loca.lt" to "[C2] Đường hầm ngược localtunnel (loca.lt)",
        "bore.pub" to "[C2] Đường hầm TCP ngược bore.pub",
        "workers.dev" to "[C2] Tham chiếu endpoint serverless workers.dev",
        "webhook.site" to "[Exfil] Gửi dữ liệu về webhook.site",
        "pipedream.net" to "[Exfil] Gửi dữ liệu về pipedream.net",
        "pastebin.com/raw" to "[C2] Tải cấu hình/payload từ pastebin raw",
        "paste.ee" to "[C2] Tải payload từ paste.ee",
        "raw.githubusercontent.com" to "[C2] Tải tài nguyên tĩnh từ GitHub Raw",
        "api.ipify.org" to "[Recon] Dò địa chỉ IP công khai (ipify)",
        "ip-api.com" to "[Recon] Định vị quốc gia/ISP nạn nhân (ip-api)",
        "onion.ws" to "[C2] Tham chiếu proxy mạng ẩn danh Tor (.onion.ws)",
        ".onion" to "[C2] Tham chiếu dịch vụ ẩn Tor (.onion)",
        "Runtime.getRuntime" to "[Shell] Gọi lệnh hệ thống (Runtime.exec)",
        "ProcessBuilder" to "[Shell] Khởi chạy tiến trình hệ thống (ProcessBuilder)",
        "su -c" to "[Root] Thử chạy lệnh với quyền root (su -c)",
        "/system/bin/su" to "[Root] Tham chiếu binary su",
        "chmod 777" to "[Shell] Mở quyền thực thi toàn phần (chmod 777)",
        "chmod 755" to "[Shell] Cấp quyền thực thi binary nhúng (chmod 755)",
        "magisk" to "[Root] Tham chiếu công cụ Magisk",
        "AccessibilityService" to "[Trojan] Tham chiếu dịch vụ Trợ năng (Accessibility)",
        "performGlobalAction" to "[Trojan] Tự động điều hướng/bấm phím hệ thống qua Trợ năng",
        "dispatchGesture" to "[Trojan] Giả lập thao tác vuốt/chạm tự động (Auto-click RAT)",
        "ACTION_CLICK" to "[Trojan] Tự động click nút giao diện qua AccessibilityNodeInfo",
        "TYPE_APPLICATION_OVERLAY" to "[Overlay] Vẽ cửa sổ đè lên ứng dụng ngân hàng/ví",
        "NotificationListenerService" to "[OTP-Stealer] Đọc trộm nội dung thông báo / mã OTP 2FA",
        "DeviceAdminReceiver" to "[Trojan] Tham chiếu quyền Quản trị thiết bị (chống gỡ cài đặt)",
        "lockNow" to "[Ransom] Gọi khóa màn hình cưỡng bức qua DevicePolicyManager",
        "resetPassword" to "[Ransom] Cố gắng đổi mật khẩu khóa máy (Screen-Locker Ransomware)",
        "setComponentEnabledSetting" to "[Stealth] Ẩn biểu tượng ứng dụng khỏi màn hình chính",
        "MediaProjection" to "[Spyware] Ghi hình/chụp màn hình trực tiếp (MediaProjection)",
        "VirtualDisplay" to "[RAT] Dựng màn hình ảo điều khiển từ xa (HVNC/Screen-Share)",
        "getDeviceId" to "[Spyware] Thu thập IMEI / Device ID",
        "getLine1Number" to "[Spyware] Đọc số điện thoại SIM",
        "getSubscriberId" to "[Spyware] Thu thập mã IMSI thẻ SIM",
        "sendTextMessage" to "[SMS] Gửi tin nhắn SMS ngầm (SmsManager)",
        "content://sms" to "[SMS] Truy vấn trực tiếp cơ sở dữ liệu SMS/OTP",
        "content://call_log" to "[SpyLoan] Truy vấn trực tiếp lịch sử cuộc gọi",
        "ContactsContract" to "[SpyLoan] Thu thập toàn bộ danh bạ điện thoại",
        "getPrimaryClip" to "[Stealer] Đọc nội dung clipboard (nguy cơ cướp ví/OTP)",
        "setPrimaryClip" to "[Clipper] Ghi đè clipboard (nguy cơ tráo địa chỉ ví crypto)",
        "mnemonic" to "[Crypto-Stealer] Dò cụm từ khôi phục ví (seed phrase / mnemonic)",
        "eth_sendTransaction" to "[Crypto-Drainer] Gọi giao dịch chuyển tiền Ethereum/EVM",
        "AudioRecord" to "[Spyware] Tham chiếu ghi âm micro trực tiếp (AudioRecord)",
        "VirtualApp" to "[Cloner] Khung giả lập app ảo (VirtualApp)",
        "DroidPlugin" to "[Cloner] Khung nạp plugin ẩn (DroidPlugin)",
        "keylogger" to "[Spyware] Chuỗi dấu hiệu ghi phím (keylogger)",
        "getLastKnownLocation" to "[Spyware] Truy vấn vị trí GPS cuối cùng",
        "addJavascriptInterface" to "[WebView] Mở cầu nối JavaScript-Native dễ bị RCE/XSS",
        "ALLOW_ALL_HOSTNAME_VERIFIER" to "[TLS-Bypass] Tắt xác thực tên miền HTTPS (dễ bị MITM)",
        "onReceivedSslError" to "[TLS-Bypass] Xử lý lỗi chứng chỉ SSL WebView (kiểm tra proceed())",
        "TrustAllCerts" to "[TLS-Bypass] Bỏ qua xác thực chứng chỉ SSL/TLS",
        "REQUEST_IGNORE_BATTERY_OPTIMIZATIONS" to "[Persistence] Xin chạy nền vĩnh viễn né tối ưu pin",
        "BOOT_COMPLETED" to "[Persistence] Đăng ký tự khởi động cùng hệ điều hành"
    )

    fun scanUri(context: Context, uri: Uri): FileScanResult {
        val fileName = queryDisplayName(context, uri) ?: "unknown_file.apk"
        val tempFile = File(context.cacheDir, "scan_${System.currentTimeMillis()}.apk")
        return try {
            context.contentResolver.openInputStream(uri)?.use { input ->
                FileOutputStream(tempFile).use { out ->
                    val buf = ByteArray(16 * 1024)
                    var read: Int
                    while (input.read(buf).also { read = it } != -1) {
                        out.write(buf, 0, read)
                    }
                }
            }
            scanLocalFile(context, tempFile, fileName)
        } finally {
            tempFile.delete()
        }
    }

    /**
     * Deep-scans an already installed Android package's base APK directly on device.
     */
    fun scanInstalledPackage(context: Context, packageName: String): FileScanResult? {
        return try {
            val pm = context.packageManager
            val appInfo = pm.getApplicationInfo(packageName, 0)
            val srcFile = File(appInfo.sourceDir ?: return null)
            if (!srcFile.exists() || !srcFile.canRead()) return null
            val label = try { pm.getApplicationLabel(appInfo).toString() } catch (_: Exception) { packageName }
            scanLocalFile(context, srcFile, "$label ($packageName).apk")
        } catch (_: Exception) {
            null
        }
    }

    fun scanLocalFile(context: Context, targetFile: File, displayName: String): FileScanResult {
        val sha256Md = MessageDigest.getInstance("SHA-256")
        val sha1Md = MessageDigest.getInstance("SHA-1")
        val md5Md = MessageDigest.getInstance("MD5")
        val freq = LongArray(256)
        var totalBytes = 0L
        val headBytes = ByteArray(8)
        var headCaptured = 0

        targetFile.inputStream().buffered().use { input ->
            val buf = ByteArray(16 * 1024)
            var read: Int
            while (input.read(buf).also { read = it } != -1) {
                if (headCaptured < headBytes.size) {
                    val toCopy = minOf(read, headBytes.size - headCaptured)
                    System.arraycopy(buf, 0, headBytes, headCaptured, toCopy)
                    headCaptured += toCopy
                }
                sha256Md.update(buf, 0, read)
                sha1Md.update(buf, 0, read)
                md5Md.update(buf, 0, read)
                totalBytes += read
                for (i in 0 until read) {
                    freq[buf[i].toInt() and 0xFF]++
                }
            }
        }

        val sha256 = sha256Md.digest().joinToString("") { "%02x".format(it) }
        val sha1 = sha1Md.digest().joinToString("") { "%02x".format(it) }
        val md5 = md5Md.digest().joinToString("") { "%02x".format(it) }
        val sigHit = SignatureDbManager.lookup(md5, sha1, sha256)
        val entropy = computeEntropy(freq, totalBytes)
        val magicMismatch = detectMagicSpoofing(displayName, headBytes, headCaptured)

        val suspiciousEntries = mutableListOf<String>()
        val iocFindings = mutableListOf<String>()
        val matchedNeedles = mutableListOf<String>()
        val nativeLibs = mutableSetOf<String>()
        val extractedDomainsSet = LinkedHashSet<String>()
        var dexCount = 0
        var hasV1CertEntry = false
        var detectedPacker: String? = null
        var isApkOrZip = false

        if (magicMismatch != null) {
            suspiciousEntries.add(magicMismatch)
        }

        try {
            ZipInputStream(targetFile.inputStream().buffered()).use { zis ->
                var entry = zis.nextEntry
                var entryCount = 0
                var inspectedBytes = 0L
                val foundIocs = mutableSetOf<String>()
                val foundNeedles = mutableSetOf<String>()
                val activeRules = getActiveSignatures()

                while (entry != null) {
                    isApkOrZip = true
                    entryCount++
                    if (entryCount > MAX_ZIP_ENTRIES) {
                        suspiciousEntries.add("Nghi vấn ZIP Bomb: vượt quá $MAX_ZIP_ENTRIES mục bên trong archive")
                        break
                    }

                    val name = entry.name
                    val lower = name.lowercase()

                    if (name.contains("..") || name.contains('\u0000')) {
                        suspiciousEntries.add("Đường dẫn bất thường (Zip Slip): $name")
                    }

                    if (disguisedDoubleExtRegex.containsMatchIn(lower)) {
                        suspiciousEntries.add("Ngụy trang phần mở rộng kép: $name")
                    }

                    if (lower.matches(Regex("^classes\\d*\\.dex$"))) {
                        dexCount++
                    }

                    if (lower.startsWith("meta-inf/") &&
                        (lower.endsWith(".rsa") || lower.endsWith(".dsa") || lower.endsWith(".ec"))
                    ) {
                        hasV1CertEntry = true
                    }

                    if (lower.endsWith(".so")) {
                        val baseSo = name.substringAfterLast('/')
                        if (nativeLibs.size < 24) nativeLibs.add(baseSo)
                        if (!lower.startsWith("lib/")) {
                            suspiciousEntries.add("Thư viện native đặt ngoài thư mục lib/: $name")
                        }
                    }

                    if (detectedPacker == null) {
                        for ((marker, packerName) in knownPackerMarkers) {
                            if (lower.contains(marker)) {
                                detectedPacker = packerName
                                break
                            }
                        }
                    }

                    val isHiddenAssetPath = lower.startsWith("assets/") || lower.startsWith("res/raw/")
                    val isSuspiciousAsset = isHiddenAssetPath && suspiciousAssetExt.any { lower.endsWith(it) }
                    if (isSuspiciousAsset) {
                        suspiciousEntries.add("Payload ẩn trong $name")
                    }

                    val shouldInspectContent = isSuspiciousAsset ||
                        lower.endsWith(".dex") || lower.endsWith(".xml") ||
                        lower.endsWith(".sh") || lower.endsWith(".txt") ||
                        lower.endsWith(".so") || lower.endsWith(".json")

                    if (shouldInspectContent && inspectedBytes < MAX_TOTAL_INSPECTED_BYTES && !entry.isDirectory) {
                        val content = zis.readBytesLimited(MAX_ENTRY_INSPECT_BYTES)
                        inspectedBytes += content.size

                        if (isSuspiciousAsset && content.size >= 1024) {
                            val entryEntropy = computeBytesEntropy(content)
                            if (entryEntropy > HIGH_ASSET_ENTROPY_THRESHOLD) {
                                suspiciousEntries.add("Asset nén/mã hóa cao (${"%.2f".format(entryEntropy)}): $name")
                            }
                        }

                        val text = String(content, Charsets.ISO_8859_1)
                        for ((needle, desc) in activeRules) {
                            if (needle in text) {
                                if (foundNeedles.add(needle)) {
                                    matchedNeedles.add(needle)
                                }
                                if (foundIocs.add(desc)) {
                                    iocFindings.add(desc)
                                }
                            }
                        }

                        // Extract embedded HTTP/HTTPS hostnames for C2/tracker cross-checking
                        if (extractedDomainsSet.size < 20 && (lower.endsWith(".dex") || lower.endsWith(".xml") || lower.endsWith(".json"))) {
                            val matches = embeddedUrlRegex.findAll(text)
                            for (m in matches) {
                                val host = m.groupValues[1].lowercase().trimEnd('.')
                                if (host.length in 4..100 &&
                                    host !in benignSchemaDomains &&
                                    !host.endsWith(".android.com") &&
                                    !host.endsWith(".w3.org")
                                ) {
                                    extractedDomainsSet.add(host)
                                    if (extractedDomainsSet.size >= 20) break
                                }
                            }
                        }
                    }

                    zis.closeEntry()
                    entry = zis.nextEntry
                }
            }
        } catch (_: Exception) {
        }

        val extractedDomains = extractedDomainsSet.toList()
        val flaggedDomains = mutableListOf<Pair<String, String>>()
        for (domain in extractedDomains) {
            val check = ThreatBlocklist.checkDomainQuick(domain)
            if (check.blocked) {
                flaggedDomains.add(domain to check.reason)
            }
        }

        val detectedFramework = inferAppFramework(nativeLibs)
        val hasV2SigBlock = if (isApkOrZip) checkApkSigBlockV2(targetFile) else false
        val isJanusVuln = isApkOrZip && hasV1CertEntry && !hasV2SigBlock

        var pkgName: String? = null
        var verName: String? = null
        var declaredPerms = emptyList<String>()
        var certSubject: String? = null
        var certSha256: String? = null
        var isDebugCert = false
        val manifestFlags = mutableListOf<String>()

        if (isApkOrZip) {
            @Suppress("DEPRECATION")
            val flags = PackageManager.GET_PERMISSIONS or
                PackageManager.GET_ACTIVITIES or
                PackageManager.GET_SERVICES or
                PackageManager.GET_RECEIVERS or
                PackageManager.GET_PROVIDERS or
                PackageManager.GET_SIGNING_CERTIFICATES or
                PackageManager.GET_SIGNATURES
            @Suppress("DEPRECATION")
            val pkgInfo = try {
                context.packageManager.getPackageArchiveInfo(targetFile.absolutePath, flags)
            } catch (_: Exception) {
                null
            }
            if (pkgInfo != null) {
                pkgName = pkgInfo.packageName
                verName = pkgInfo.versionName ?: "N/A"
                declaredPerms = pkgInfo.requestedPermissions?.toList() ?: emptyList()

                val certInfo = extractArchiveCertificate(pkgInfo)
                if (certInfo != null) {
                    certSubject = certInfo.first
                    certSha256 = certInfo.second
                    isDebugCert = certInfo.third
                    if (isDebugCert) {
                        manifestFlags.add("Cảnh báo: APK ký bằng chứng chỉ Android Debug (bản mod/biên dịch lậu)")
                    }
                }

                val appInfo = pkgInfo.applicationInfo
                if (appInfo != null) {
                    val targetSdk = appInfo.targetSdkVersion
                    val minSdk = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.N) appInfo.minSdkVersion else 0
                    manifestFlags.add("SDK: min $minSdk / target $targetSdk • $detectedFramework")
                    if (targetSdk in 1..27) {
                        manifestFlags.add("Cảnh báo: targetSdk cũ ($targetSdk) né giới hạn bảo mật Android mới")
                    }
                    if ((appInfo.flags and ApplicationInfo.FLAG_DEBUGGABLE) != 0) {
                        manifestFlags.add("Rủi ro: Bật cờ android:debuggable=true")
                    }
                    if ((appInfo.flags and ApplicationInfo.FLAG_ALLOW_BACKUP) != 0) {
                        manifestFlags.add("Lưu ý: Cho phép sao lưu dữ liệu (allowBackup=true)")
                    }
                    if ((appInfo.flags and ApplicationInfo.FLAG_USES_CLEARTEXT_TRAFFIC) != 0) {
                        manifestFlags.add("Rủi ro: Cho phép lưu lượng HTTP không mã hóa (cleartextTraffic)")
                    }
                }

                val exportedCount = (pkgInfo.activities?.count { it.exported } ?: 0) +
                    (pkgInfo.services?.count { it.exported } ?: 0) +
                    (pkgInfo.receivers?.count { it.exported } ?: 0) +
                    (pkgInfo.providers?.count { it.exported } ?: 0)
                if (exportedCount > 0) {
                    manifestFlags.add("Thành phần exported ra ngoài: $exportedCount component")
                }

                val sigSchemeLabel = when {
                    hasV2SigBlock && hasV1CertEntry -> "Chữ ký APK: v1 + v2/v3 hợp lệ"
                    hasV2SigBlock -> "Chữ ký APK: v2/v3 Block hợp lệ"
                    hasV1CertEntry -> "Cảnh báo Janus (CVE-2017-13156): Chỉ có JAR v1, thiếu v2/v3!"
                    else -> "Cảnh báo: Không tìm thấy khối chữ ký số APK!"
                }
                manifestFlags.add(sigSchemeLabel)
            }
        }

        if (detectedPacker != null) {
            suspiciousEntries.add(0, "Phát hiện bộ đóng gói/che giấu mã: $detectedPacker")
        }

        var score = 0
        if (entropy > 7.65) score += 18
        if (detectedPacker != null) score += 18
        if (magicMismatch != null) score += 25
        if (isDebugCert) score += 18
        if (isJanusVuln) score += 12
        score += (suspiciousEntries.size * 14).coerceAtMost(36)
        score += (iocFindings.size * 8).coerceAtMost(48)

        val threatFlaggedDomains = flaggedDomains.count { (_, reason) ->
            !reason.contains("Quảng cáo") && !reason.contains("Tracker") && !reason.contains("SDK")
        }
        score += (threatFlaggedDomains * 14).coerceAtMost(28)

        val hasAcc = declaredPerms.any { it.contains("BIND_ACCESSIBILITY_SERVICE") }
        val hasNotif = declaredPerms.any { it.contains("BIND_NOTIFICATION_LISTENER_SERVICE") }
        val hasSms = declaredPerms.any { it.contains("SMS") }
        val hasOverlay = declaredPerms.any { it.contains("SYSTEM_ALERT_WINDOW") }
        if (hasAcc && (hasSms || hasOverlay || hasNotif)) score += 30
        else if (hasAcc || hasSms || hasNotif) score += 15

        if (pkgName != null && !hasV2SigBlock && !hasV1CertEntry) {
            score += 20
        }

        if (sigHit != null) score = 100
        val owaspFindings = OwaspMastgChecker.evaluate(
            declaredPermissions = declaredPerms,
            iocFindings = iocFindings,
            entropy = entropy,
            suspiciousEntries = suspiciousEntries,
            matchedNeedles = matchedNeedles,
            manifestFlags = manifestFlags,
            packerDetected = detectedPacker,
            flaggedDomains = flaggedDomains,
            isDebugCert = isDebugCert,
            isJanusVulnerable = isJanusVuln
        )
        val finalScore = score.coerceIn(0, 100)
        val level = when {
            finalScore >= 70 -> RiskLevel.CRITICAL
            finalScore >= 45 -> RiskLevel.HIGH
            finalScore >= 20 -> RiskLevel.MEDIUM
            else -> RiskLevel.LOW
        }

        return FileScanResult(
            fileName = displayName,
            fileSizeBytes = totalBytes,
            sha256 = sha256,
            sha1 = sha1,
            md5 = md5,
            entropy = entropy,
            isApkOrZip = isApkOrZip,
            packageName = pkgName,
            versionName = verName,
            declaredPermissions = declaredPerms,
            suspiciousEntries = suspiciousEntries,
            iocFindings = iocFindings,
            riskScore = finalScore,
            riskLevel = level,
            signatureHit = sigHit,
            owaspFindings = owaspFindings,
            dexCount = dexCount,
            nativeLibs = nativeLibs.sorted(),
            packerDetected = detectedPacker,
            manifestFlags = manifestFlags,
            extractedDomains = extractedDomains,
            flaggedDomains = flaggedDomains,
            certSubject = certSubject,
            certSha256 = certSha256,
            isDebugCert = isDebugCert,
            detectedFramework = detectedFramework,
            magicMismatch = magicMismatch,
            isJanusVulnerable = isJanusVuln
        )
    }

    private fun detectMagicSpoofing(displayName: String, head: ByteArray, len: Int): String? {
        if (len < 4) return null
        val lowerName = displayName.lowercase()
        val isZipMagic = head[0] == 0x50.toByte() && head[1] == 0x4B.toByte() && head[2] == 0x03.toByte() && head[3] == 0x04.toByte()
        val isElfMagic = head[0] == 0x7F.toByte() && head[1] == 'E'.code.toByte() && head[2] == 'L'.code.toByte() && head[3] == 'F'.code.toByte()
        val isDexMagic = head[0] == 'd'.code.toByte() && head[1] == 'e'.code.toByte() && head[2] == 'x'.code.toByte() && head[3] == 0x0A.toByte()

        val claimsNonExecutable = lowerName.endsWith(".pdf") || lowerName.endsWith(".jpg") ||
            lowerName.endsWith(".jpeg") || lowerName.endsWith(".png") || lowerName.endsWith(".txt") ||
            lowerName.endsWith(".mp3") || lowerName.endsWith(".mp4")

        return when {
            claimsNonExecutable && isElfMagic -> "Giả mạo định dạng: tên file '$displayName' nhưng lõi là mã thực thi ELF!"
            claimsNonExecutable && isDexMagic -> "Giả mạo định dạng: tên file '$displayName' nhưng lõi là bytecode Android DEX!"
            claimsNonExecutable && isZipMagic -> "Giả mạo định dạng: tên file '$displayName' nhưng lõi là file nén APK/ZIP!"
            else -> null
        }
    }

    private fun inferAppFramework(nativeLibs: Set<String>): String {
        val lower = nativeLibs.map { it.lowercase() }
        return when {
            lower.any { it.contains("libflutter") } -> "Flutter"
            lower.any { it.contains("libreactnative") || it.contains("libhermes") } -> "React Native"
            lower.any { it.contains("libunity") || it.contains("libil2cpp") } -> "Unity Engine"
            lower.any { it.contains("libmonodroid") } -> "Xamarin / .NET"
            lower.any { it.contains("libpairipcore") } -> "Kotlin/Java (Play Integrity)"
            lower.isNotEmpty() -> "Kotlin/Java + Native JNI"
            else -> "Thuần Kotlin / Java"
        }
    }

    @Suppress("DEPRECATION")
    private fun extractArchiveCertificate(pkgInfo: android.content.pm.PackageInfo): Triple<String, String, Boolean>? {
        return try {
            val sigBytes = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                pkgInfo.signingInfo?.apkContentsSigners?.firstOrNull()?.toByteArray()
                    ?: pkgInfo.signatures?.firstOrNull()?.toByteArray()
            } else {
                pkgInfo.signatures?.firstOrNull()?.toByteArray()
            } ?: return null

            val md = MessageDigest.getInstance("SHA-256")
            val sha = md.digest(sigBytes).joinToString("") { "%02x".format(it) }
            val cf = CertificateFactory.getInstance("X.509")
            val cert = cf.generateCertificate(ByteArrayInputStream(sigBytes)) as? X509Certificate
            val subject = cert?.subjectX500Principal?.name ?: "Unknown X.509"
            val isDebug = subject.contains("CN=Android Debug", ignoreCase = true) ||
                (subject.contains("O=Android", ignoreCase = true) && subject.contains("OU=Android", ignoreCase = true))
            Triple(subject, sha, isDebug)
        } catch (_: Exception) {
            null
        }
    }

    private fun checkApkSigBlockV2(file: File): Boolean {
        return try {
            val len = file.length()
            if (len < 64) return false
            val readLen = minOf(len, 65_536L).toInt()
            val tail = ByteArray(readLen)
            RandomAccessFile(file, "r").use { raf ->
                raf.seek(len - readLen)
                raf.readFully(tail)
            }
            val text = String(tail, Charsets.ISO_8859_1)
            text.contains("APK Sig Block 42")
        } catch (_: Exception) {
            false
        }
    }

    fun queryVirusTotalHash(sha256: String, apiKey: String): String {
        if (apiKey.isBlank()) return "Chưa nhập VirusTotal API Key trong mục Hệ thống."
        var conn: HttpURLConnection? = null
        return try {
            val url = URL("https://www.virustotal.com/api/v3/files/$sha256")
            conn = url.openConnection() as HttpURLConnection
            conn.requestMethod = "GET"
            conn.setRequestProperty("x-apikey", apiKey.trim())
            conn.connectTimeout = 8000
            conn.readTimeout = 8000

            when (conn.responseCode) {
                200 -> {
                    val body = conn.inputStream.bufferedReader().use { it.readText() }
                    val stats = JSONObject(body)
                        .getJSONObject("data")
                        .getJSONObject("attributes")
                        .getJSONObject("last_analysis_stats")
                    val malicious = stats.optInt("malicious", 0)
                    val suspicious = stats.optInt("suspicious", 0)
                    val harmless = stats.optInt("harmless", 0)
                    val undetected = stats.optInt("undetected", 0)
                    "VirusTotal: $malicious độc hại / $suspicious nghi ngờ ($harmless sạch, $undetected chưa rõ)"
                }
                404 -> "VirusTotal: Hash chưa từng xuất hiện trên hệ thống."
                401 -> "VirusTotal: API Key không hợp lệ."
                429 -> "VirusTotal: Quá giới hạn request miễn phí, thử lại sau."
                else -> "VirusTotal HTTP ${conn.responseCode}"
            }
        } catch (e: Exception) {
            "Lỗi kết nối VirusTotal: ${e.message}"
        } finally {
            conn?.disconnect()
        }
    }

    private fun computeBytesEntropy(bytes: ByteArray): Double {
        if (bytes.isEmpty()) return 0.0
        val freq = LongArray(256)
        for (b in bytes) {
            freq[b.toInt() and 0xFF]++
        }
        return computeEntropy(freq, bytes.size.toLong())
    }

    private fun computeEntropy(freq: LongArray, total: Long): Double {
        if (total <= 0L) return 0.0
        var h = 0.0
        val totalD = total.toDouble()
        for (c in freq) {
            if (c == 0L) continue
            val p = c.toDouble() / totalD
            h -= p * (ln(p) / ln(2.0))
        }
        return h
    }

    private fun queryDisplayName(context: Context, uri: Uri): String? {
        return try {
            context.contentResolver.query(uri, null, null, null, null)?.use { cursor ->
                val idx = cursor.getColumnIndex(OpenableColumns.DISPLAY_NAME)
                if (idx >= 0 && cursor.moveToFirst()) cursor.getString(idx) else null
            }
        } catch (_: Exception) {
            null
        }
    }

    private fun ZipInputStream.readBytesLimited(maxBytes: Int): ByteArray {
        val out = ByteArrayOutputStream()
        val buf = ByteArray(8192)
        var total = 0
        while (total < maxBytes) {
            val read = read(buf, 0, minOf(buf.size, maxBytes - total))
            if (read <= 0) break
            out.write(buf, 0, read)
            total += read
        }
        return out.toByteArray()
    }
}
