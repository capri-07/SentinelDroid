package com.sentineldroid.security.posture

import android.app.KeyguardManager
import android.app.admin.DevicePolicyManager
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

    private val trustedSystemPrefixes = listOf(
        "com.android.",
        "com.google.android.",
        "com.coloros.",
        "com.oplus.",
        "com.heytap.",
        "com.oppo.",
        "com.samsung."
    )

    fun runChecks(context: Context): PostureReport {
        val checks = mutableListOf<PostureCheckItem>()
        val cr = context.contentResolver

        // 1. Root indicator check
        val hasTestKeys = Build.TAGS?.contains("test-keys") == true
        val foundSu = rootPaths.any { File(it).exists() }
        val rootDetected = hasTestKeys || foundSu
        checks.add(
            PostureCheckItem(
                title = "Trạng thái Root / Tamper",
                status = if (rootDetected) "Phát hiện dấu hiệu" else "Bình thường",
                detail = if (rootDetected) "Phát hiện binary su/Magisk hoặc bản ROM test-keys." else "Không thấy dấu hiệu chiếm quyền root.",
                passed = !rootDetected,
                penalty = 24
            )
        )

        // 2. Active Third-Party Accessibility Services (Top Banking Trojan vector)
        val activeAccApps = findThirdPartyComponents(
            rawSetting = try { Settings.Secure.getString(cr, Settings.Secure.ENABLED_ACCESSIBILITY_SERVICES) } catch (_: Exception) { null },
            ownPkg = context.packageName
        )
        checks.add(
            PostureCheckItem(
                title = "Dịch vụ Trợ năng (Accessibility)",
                status = if (activeAccApps.isEmpty()) "An toàn" else "${activeAccApps.size} app đang bật",
                detail = if (activeAccApps.isEmpty()) {
                    "Không có ứng dụng bên thứ ba nào giữ quyền điều khiển màn hình."
                } else {
                    "Kiểm tra kỹ quyền Trợ năng của: ${activeAccApps.take(3).joinToString(", ")}."
                },
                passed = activeAccApps.isEmpty(),
                penalty = 18
            )
        )

        // 3. Active Notification / OTP Listeners
        val activeNotifApps = findThirdPartyComponents(
            rawSetting = try { Settings.Secure.getString(cr, "enabled_notification_listeners") } catch (_: Exception) { null },
            ownPkg = context.packageName
        )
        checks.add(
            PostureCheckItem(
                title = "Quyền đọc Thông báo / OTP",
                status = if (activeNotifApps.isEmpty()) "Sạch" else "${activeNotifApps.size} app theo dõi",
                detail = if (activeNotifApps.isEmpty()) {
                    "Không có ứng dụng ngoài nào đang đọc thông báo nền."
                } else {
                    "Các app đọc được thông báo/OTP: ${activeNotifApps.take(3).joinToString(", ")}."
                },
                passed = activeNotifApps.isEmpty(),
                penalty = 12
            )
        )

        // 4. Active Third-Party Device Administrators (Anti-Uninstall / Ransomware vector)
        val thirdPartyAdmins = findThirdPartyDeviceAdmins(context)
        checks.add(
            PostureCheckItem(
                title = "Quản trị thiết bị (Device Admin)",
                status = if (thirdPartyAdmins.isEmpty()) "Sạch" else "${thirdPartyAdmins.size} app quản trị",
                detail = if (thirdPartyAdmins.isEmpty()) {
                    "Không có ứng dụng ngoài nào giữ quyền khóa máy / chống gỡ cài đặt."
                } else {
                    "App đang giữ quyền Device Admin: ${thirdPartyAdmins.take(3).joinToString(", ")}."
                },
                passed = thirdPartyAdmins.isEmpty(),
                penalty = 16
            )
        )

        // 5. User-installed CA Certificates (MITM risk)
        val userCaCount = countUserCaCertificates()
        checks.add(
            PostureCheckItem(
                title = "Chứng chỉ CA người dùng (MITM)",
                status = if (userCaCount > 0) "$userCaCount chứng chỉ lạ" else "Sạch",
                detail = if (userCaCount > 0) "Có chứng chỉ CA tự cài, có nguy cơ bị giải mã lưu lượng HTTPS." else "Không phát hiện chứng chỉ CA lạ.",
                passed = userCaCount == 0,
                penalty = 24
            )
        )

        // 6. System HTTP Proxy (MITM traffic hijacking check)
        val proxyHost = detectActiveHttpProxy(cr)
        checks.add(
            PostureCheckItem(
                title = "Proxy HTTP hệ thống (MITM)",
                status = if (proxyHost.isEmpty()) "Không dùng" else proxyHost,
                detail = if (proxyHost.isEmpty()) {
                    "Lưu lượng mạng đi trực tiếp, không qua máy chủ proxy trung gian."
                } else {
                    "Phát hiện cấu hình Proxy ($proxyHost). Kiểm tra xem có phải mạng công ty/dev hợp lệ không."
                },
                passed = proxyHost.isEmpty(),
                penalty = 14
            )
        )

        // 7. USB Debugging (ADB)
        val adbEnabled = try {
            Settings.Global.getInt(cr, Settings.Global.ADB_ENABLED, 0) == 1
        } catch (_: Exception) {
            false
        }
        checks.add(
            PostureCheckItem(
                title = "Gỡ lỗi USB (ADB)",
                status = if (adbEnabled) "Đang bật" else "Đã tắt",
                detail = if (adbEnabled) "Nên tắt khi không lập trình để tránh bị điều khiển qua cáp/mạng." else "Đã khóa kết nối ADB.",
                passed = !adbEnabled,
                penalty = 10
            )
        )

        // 8. Wireless Debugging (ADB over Wi-Fi, Android 11+)
        val adbWifiEnabled = try {
            Settings.Global.getInt(cr, "adb_wifi_enabled", 0) == 1
        } catch (_: Exception) {
            false
        }
        checks.add(
            PostureCheckItem(
                title = "Gỡ lỗi không dây (ADB Wi-Fi)",
                status = if (adbWifiEnabled) "Đang mở" else "Đã tắt",
                detail = if (adbWifiEnabled) "Cổng ADB không dây đang mở trên mạng nội bộ, nên tắt khi dùng Wi-Fi công cộng." else "Không mở cổng ADB qua mạng Wi-Fi.",
                passed = !adbWifiEnabled,
                penalty = 10
            )
        )

        // 9. Developer Options
        val devEnabled = try {
            Settings.Global.getInt(cr, Settings.Global.DEVELOPMENT_SETTINGS_ENABLED, 0) == 1
        } catch (_: Exception) {
            false
        }
        checks.add(
            PostureCheckItem(
                title = "Tùy chọn nhà phát triển",
                status = if (devEnabled) "Đang bật" else "Đã tắt",
                detail = if (devEnabled) "Đang mở chế độ nhà phát triển (giữ bật nếu bạn đang dùng Termux/ADB)." else "Đã khóa an toàn.",
                passed = !devEnabled,
                penalty = 4
            )
        )

        // 10. Screen lock security
        val km = context.getSystemService(Context.KEYGUARD_SERVICE) as? KeyguardManager
        val isSecureLock = km?.isDeviceSecure == true
        checks.add(
            PostureCheckItem(
                title = "Khóa màn hình sinh trắc / PIN",
                status = if (isSecureLock) "Đã bật" else "Chưa đặt",
                detail = if (isSecureLock) "Thiết bị được bảo vệ bằng mã PIN, mật khẩu hoặc vân tay." else "Cần đặt khóa màn hình ngay để bảo vệ dữ liệu.",
                passed = isSecureLock,
                penalty = 15
            )
        )

        // 11. Security patch recency
        val patchStr = Build.VERSION.SECURITY_PATCH
        val patchAgeDays = daysSincePatch(patchStr)
        val patchOk = patchAgeDays in 0..180
        checks.add(
            PostureCheckItem(
                title = "Bản vá bảo mật Android",
                status = patchStr,
                detail = if (patchOk) "Còn tương đối mới ($patchAgeDays ngày)." else "Đã $patchAgeDays ngày chưa cập nhật bản vá hệ điều hành.",
                passed = patchOk,
                penalty = 6
            )
        )

        // 12. Verified Boot
        val vbState = getSystemProp("ro.boot.verifiedbootstate")
        val vbOk = vbState.isEmpty() || vbState == "green"
        checks.add(
            PostureCheckItem(
                title = "Chuỗi khởi động Verified Boot",
                status = if (vbState.isEmpty()) "Mặc định" else vbState,
                detail = if (vbOk) "Toàn vẹn phân vùng khởi động hợp lệ." else "Bootloader có dấu hiệu đã mở khóa ($vbState).",
                passed = vbOk,
                penalty = 15
            )
        )

        // 13. System Private DNS (DoT)
        val privateDnsMode = try { Settings.Global.getString(cr, "private_dns_mode") ?: "" } catch (_: Exception) { "" }
        val privateDnsHost = try { Settings.Global.getString(cr, "private_dns_specifier") ?: "" } catch (_: Exception) { "" }
        val dnsStatus = when (privateDnsMode) {
            "hostname" -> if (privateDnsHost.isNotBlank()) "DoT: $privateDnsHost" else "DoT đang bật"
            "opportunistic" -> "Tự động"
            "off" -> "Tắt (dùng VPN DoH)"
            else -> "Mặc định OS"
        }
        checks.add(
            PostureCheckItem(
                title = "DNS Riêng tư hệ thống",
                status = dnsStatus,
                detail = if (privateDnsMode == "hostname") {
                    "Lưu ý: Private DNS DoT cố định có thể bỏ qua bộ lọc VPN cục bộ; nên đặt 'Tắt' hoặc 'Tự động' khi dùng Liquid Shield."
                } else {
                    "Tương thích tối ưu với tường lửa DoH RFC 8484 của SentinelDroid."
                },
                passed = privateDnsMode != "hostname",
                penalty = 4
            )
        )

        // 14. Active network transport
        val cm = context.getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager
        val caps = cm?.activeNetwork?.let { cm.getNetworkCapabilities(it) }
        val transport = when {
            caps == null -> "Ngoại tuyến"
            caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN) -> "Qua VPN / Liquid Shield"
            caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) -> "Wi-Fi"
            caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) -> "Dữ liệu di động"
            else -> "Mạng khác"
        }
        checks.add(
            PostureCheckItem(
                title = "Giao diện mạng đang hoạt động",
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

    private fun findThirdPartyDeviceAdmins(context: Context): List<String> {
        return try {
            val dpm = context.getSystemService(Context.DEVICE_POLICY_SERVICE) as? DevicePolicyManager
                ?: return emptyList()
            val admins = dpm.activeAdmins ?: return emptyList()
            admins.map { it.packageName }
                .distinct()
                .filter { pkg ->
                    pkg != context.packageName && trustedSystemPrefixes.none { pkg.startsWith(it) }
                }
        } catch (_: Exception) {
            emptyList()
        }
    }

    private fun detectActiveHttpProxy(cr: android.content.ContentResolver): String {
        val sysHost = try { System.getProperty("http.proxyHost")?.trim().orEmpty() } catch (_: Exception) { "" }
        if (sysHost.isNotEmpty()) {
            val sysPort = try { System.getProperty("http.proxyPort")?.trim().orEmpty() } catch (_: Exception) { "" }
            return if (sysPort.isNotEmpty()) "$sysHost:$sysPort" else sysHost
        }
        val globalProxy = try { Settings.Global.getString(cr, Settings.Global.HTTP_PROXY)?.trim().orEmpty() } catch (_: Exception) { "" }
        return if (globalProxy.isNotEmpty() && globalProxy != ":0") globalProxy else ""
    }

    private fun findThirdPartyComponents(rawSetting: String?, ownPkg: String): List<String> {
        if (rawSetting.isNullOrBlank()) return emptyList()
        return rawSetting.split(':')
            .mapNotNull { comp -> comp.substringBefore('/').trim().takeIf { it.isNotEmpty() } }
            .distinct()
            .filter { pkg ->
                pkg != ownPkg && trustedSystemPrefixes.none { prefix -> pkg.startsWith(prefix) }
            }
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
