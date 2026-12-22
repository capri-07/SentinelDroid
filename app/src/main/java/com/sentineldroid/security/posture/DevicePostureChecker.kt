package com.sentineldroid.security.posture

import android.app.KeyguardManager
import android.content.Context
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.os.Build
import android.provider.Settings
import java.io.File
import java.security.KeyStore
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.concurrent.TimeUnit

data class PostureCheckItem(
    val title: String,
    val status: String,
    val detail: String,
    val passed: Boolean,
    val penalty: Int
)

data class PostureReport(
    val score: Int,
    val checks: List<PostureCheckItem>,
    val userCaCount: Int
)

object DevicePostureChecker {
    private val rootPaths = listOf(
        "/system/bin/su",
        "/system/xbin/su",
        "/sbin/su",
        "/system/app/Superuser.apk",
        "/system/bin/magisk",
        "/data/adb/magisk",
        "/su/bin/su"
    )

    fun runChecks(context: Context): PostureReport {
        val checks = mutableListOf<PostureCheckItem>()

        // 1. Root indicator check
        val hasTestKeys = Build.TAGS?.contains("test-keys") == true
        val foundSu = rootPaths.any { File(it).exists() }
        val rootDetected = hasTestKeys || foundSu
        checks.add(
            PostureCheckItem(
                title = "Trạng thái Root / Tamper",
                status = if (rootDetected) "Phát hiện dấu hiệu" else "Bình thường",
                detail = if (rootDetected) "Phát hiện binary su/Magisk hoặc test-keys." else "Không thấy dấu hiệu root cơ bản.",
                passed = !rootDetected,
                penalty = 25
            )
        )

        // 2. USB Debugging (ADB)
        val adbEnabled = try {
            Settings.Global.getInt(context.contentResolver, Settings.Global.ADB_ENABLED, 0) == 1
        } catch (_: Exception) {
            false
        }
        checks.add(
            PostureCheckItem(
                title = "Gỡ lỗi USB (ADB)",
                status = if (adbEnabled) "Đang bật" else "Đã tắt",
                detail = if (adbEnabled) "Nên tắt khi không code để tránh bị điều khiển qua cáp." else "An toàn.",
                passed = !adbEnabled,
                penalty = 15
            )
        )

        // 3. Developer Options
        val devEnabled = try {
            Settings.Global.getInt(context.contentResolver, Settings.Global.DEVELOPMENT_SETTINGS_ENABLED, 0) == 1
        } catch (_: Exception) {
            false
        }
        checks.add(
            PostureCheckItem(
                title = "Tùy chọn nhà phát triển",
                status = if (devEnabled) "Đang bật" else "Đã tắt",
                detail = if (devEnabled) "Đang mở quyền dev (giữ nếu mày đang dùng Termux/ADB)." else "Đã khóa.",
                passed = !devEnabled,
                penalty = 5
            )
        )

        // 4. User-installed CA Certificates (MITM risk)
        val userCaCount = countUserCaCertificates()
        checks.add(
            PostureCheckItem(
                title = "Chứng chỉ CA người dùng (MITM)",
                status = if (userCaCount > 0) "$userCaCount chứng chỉ lạ" else "Sạch",
                detail = if (userCaCount > 0) "Có chứng chỉ CA do người dùng cài — có thể bị soi HTTPS." else "Không phát hiện CA tự cài.",
                passed = userCaCount == 0,
                penalty = 25
            )
        )

        // 5. Screen lock security
        val km = context.getSystemService(Context.KEYGUARD_SERVICE) as? KeyguardManager
        val isSecureLock = km?.isDeviceSecure == true
        checks.add(
            PostureCheckItem(
                title = "Khóa màn hình thiết bị",
                status = if (isSecureLock) "Đã bật" else "Chưa đặt",
                detail = if (isSecureLock) "Có PIN/mẫu hình/vân tay bảo vệ." else "Đặt khóa màn hình ngay để bảo vệ dữ liệu.",
                passed = isSecureLock,
                penalty = 15
            )
        )

        // 6. Security patch recency
        val patchStr = Build.VERSION.SECURITY_PATCH
        val patchAgeDays = daysSincePatch(patchStr)
        val patchOk = patchAgeDays in 0..120
        checks.add(
            PostureCheckItem(
                title = "Bản vá bảo mật Android",
                status = patchStr,
                detail = if (patchOk) "Còn tương đối mới ($patchAgeDays ngày)." else "Đã cũ ($patchAgeDays ngày) — cân nhắc kiểm tra cập nhật.",
                passed = patchOk,
                penalty = 10
            )
        )

        // 7. Verified Boot & SELinux property
        val vbState = getSystemProp("ro.boot.verifiedbootstate")
        val vbOk = vbState.isEmpty() || vbState == "green"
        checks.add(
            PostureCheckItem(
                title = "Verified Boot",
                status = if (vbState.isEmpty()) "Không đọc được" else vbState,
                detail = if (vbOk) "Chuỗi khởi động hợp lệ." else "Bootloader có thể đã mở khóa ($vbState).",
                passed = vbOk,
                penalty = 15
            )
        )

        // 8. Active network transport
        val cm = context.getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager
        val caps = cm?.activeNetwork?.let { cm.getNetworkCapabilities(it) }
        val transport = when {
            caps == null -> "Offline"
            caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN) -> "Đang qua VPN / Firewall"
            caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) -> "Wi-Fi"
            caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) -> "Dữ liệu di động"
            else -> "Mạng khác"
        }
        checks.add(
            PostureCheckItem(
                title = "Kết nối mạng hiện tại",
                status = transport,
                detail = "Thiết bị: ${Build.MANUFACTURER} ${Build.MODEL} (Android ${Build.VERSION.RELEASE}).",
                passed = true,
                penalty = 0
            )
        )

        val totalPenalty = checks.filter { !it.passed }.sumOf { it.penalty }
        val score = (100 - totalPenalty).coerceIn(0, 100)
        return PostureReport(score = score, checks = checks, userCaCount = userCaCount)
    }

    private fun countUserCaCertificates(): Int {
        return try {
            val ks = KeyStore.getInstance("AndroidCAStore")
            ks.load(null)
            var count = 0
            val aliases = ks.aliases()
            while (aliases.hasMoreElements()) {
                val alias = aliases.nextElement()
                if (alias.startsWith("user:")) count++
            }
            count
        } catch (_: Exception) {
            0
        }
    }

    private fun daysSincePatch(patch: String): Long {
        return try {
            val fmt = SimpleDateFormat("yyyy-MM-dd", Locale.US)
            val date = fmt.parse(patch) ?: return -1
            val diff = Date().time - date.time
            TimeUnit.MILLISECONDS.toDays(diff)
        } catch (_: Exception) {
            -1
        }
    }

    private fun getSystemProp(name: String): String {
        return try {
            val proc = Runtime.getRuntime().exec(arrayOf("getprop", name))
            proc.inputStream.bufferedReader().use { it.readText().trim() }
        } catch (_: Exception) {
            ""
        }
    }
}
