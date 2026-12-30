package com.sentineldroid.security.scanner

import android.content.Context
import android.content.pm.ApplicationInfo
import android.content.pm.PackageInfo
import android.content.pm.PackageManager
import android.os.Build
import java.io.File
import java.io.FileInputStream
import java.security.MessageDigest

enum class RiskLevel(val label: String) {
    LOW("An toàn"),
    MEDIUM("Trung bình"),
    HIGH("Rủi ro cao"),
    CRITICAL("Nguy hiểm")
}

data class AuditedApp(
    val appName: String,
    val packageName: String,
    val versionName: String,
    val targetSdk: Int = 34,
    val isSystem: Boolean,
    val isSideloaded: Boolean,
    val installer: String,
    val apkSha256: String,
    val certSha256: String,
    val riskyPermissions: List<String>,
    val reasons: List<String>,
    val riskScore: Int,
    val riskLevel: RiskLevel
)

object AppAuditor {
    private val permissionWeights = mapOf(
        "android.permission.BIND_ACCESSIBILITY_SERVICE" to Pair(30, "Quyền Trợ năng (Accessibility)"),
        "android.permission.BIND_DEVICE_ADMIN" to Pair(30, "Quản trị thiết bị (Device Admin)"),
        "android.permission.BIND_NOTIFICATION_LISTENER_SERVICE" to Pair(26, "Đọc thông báo ngầm / OTP"),
        "android.permission.SYSTEM_ALERT_WINDOW" to Pair(20, "Vẽ đè màn hình (Overlay)"),
        "android.permission.REQUEST_INSTALL_PACKAGES" to Pair(20, "Tự cài đặt APK khác"),
        "android.permission.FOREGROUND_SERVICE_MEDIA_PROJECTION" to Pair(20, "Quay màn hình chạy nền"),
        "android.permission.MANAGE_EXTERNAL_STORAGE" to Pair(18, "Toàn quyền bộ nhớ trong"),
        "android.permission.READ_SMS" to Pair(18, "Đọc tin nhắn SMS"),
        "android.permission.RECEIVE_SMS" to Pair(18, "Chặn tin nhắn SMS"),
        "android.permission.SEND_SMS" to Pair(18, "Gửi tin nhắn SMS"),
        "android.permission.READ_CALL_LOG" to Pair(14, "Đọc lịch sử cuộc gọi"),
        "android.permission.PACKAGE_USAGE_STATS" to Pair(14, "Theo dõi app đang mở"),
        "android.permission.ACCESS_BACKGROUND_LOCATION" to Pair(14, "Vị trí chạy nền"),
        "android.permission.RECORD_AUDIO" to Pair(12, "Ghi âm micro"),
        "android.permission.REQUEST_DELETE_PACKAGES" to Pair(10, "Yêu cầu gỡ app khác"),
        "android.permission.CAMERA" to Pair(8, "Truy cập camera"),
        "android.permission.READ_CONTACTS" to Pair(8, "Đọc danh bạ")
    )

    private val trustedInstallers = setOf(
        "com.android.vending",
        "com.google.android.feedback"
    )

    @Suppress("DEPRECATION")
    fun auditInstalledApps(context: Context, includeSystem: Boolean = false): List<AuditedApp> {
        val pm = context.packageManager
        val flags = PackageManager.GET_PERMISSIONS or PackageManager.GET_SIGNING_CERTIFICATES
        val packages: List<PackageInfo> = pm.getInstalledPackages(flags)

        val result = mutableListOf<AuditedApp>()
        for (pkg in packages) {
            val appInfo = pkg.applicationInfo ?: continue
            val isSystem = (appInfo.flags and ApplicationInfo.FLAG_SYSTEM) != 0
            if (isSystem && !includeSystem) continue
            if (pkg.packageName == context.packageName) continue

            val appName = try {
                pm.getApplicationLabel(appInfo).toString()
            } catch (_: Exception) {
                pkg.packageName
            }

            val installer = getInstaller(pm, pkg.packageName)
            val isSideloaded = !isSystem && installer != "Google Play"

            val requestedPerms = pkg.requestedPermissions?.toList() ?: emptyList()
            val riskyPerms = mutableListOf<String>()
            val reasons = mutableListOf<String>()
            var score = 0

            if (isSideloaded) {
                score += 22
                reasons.add("Cài từ nguồn ngoài Play Store ($installer)")
            }

            if (!isSystem && appInfo.targetSdkVersion in 1..27) {
                score += 12
                reasons.add("Target SDK cũ (API ${appInfo.targetSdkVersion}) dễ vượt quyền bảo mật mới")
            }

            if (!isSystem && (appInfo.flags and ApplicationInfo.FLAG_DEBUGGABLE) != 0) {
                score += 15
                reasons.add("Bản build bật cờ debuggable=true")
            }

            for (perm in requestedPerms) {
                val info = permissionWeights[perm] ?: continue
                score += info.first
                riskyPerms.add(info.second)
            }

            val hasSms = requestedPerms.any { it.contains("SMS") }
            val hasAccessibility = "android.permission.BIND_ACCESSIBILITY_SERVICE" in requestedPerms
            val hasNotif = "android.permission.BIND_NOTIFICATION_LISTENER_SERVICE" in requestedPerms
            val hasOverlay = "android.permission.SYSTEM_ALERT_WINDOW" in requestedPerms
            if (hasAccessibility && (hasSms || hasOverlay || hasNotif)) {
                score += 25
                reasons.add("Tổ hợp quyền giống Banking Trojan / chiếm đoạt OTP")
            } else if (hasNotif && isSideloaded) {
                score += 16
                reasons.add("App ngoài Play Store có quyền đọc thông báo / OTP")
            }

            if (isSideloaded && "android.permission.REQUEST_INSTALL_PACKAGES" in requestedPerms) {
                score += 15
                reasons.add("App ngoài có thể tự tải thêm APK (Dropper)")
            }

            val apkSha = computeFileSha256(appInfo.sourceDir)
            val certSha = computeCertSha256(pkg)

            if (apkSha.length == 64) {
                val sigHit = SignatureDbManager.lookup("", "", apkSha)
                if (sigHit != null) {
                    score = 100
                    reasons.add(0, "Khớp chữ ký mã độc: $sigHit")
                }
            }

            val clampedScore = score.coerceIn(0, 100)
            val level = when {
                clampedScore >= 70 -> RiskLevel.CRITICAL
                clampedScore >= 45 -> RiskLevel.HIGH
                clampedScore >= 20 -> RiskLevel.MEDIUM
                else -> RiskLevel.LOW
            }

            result.add(
                AuditedApp(
                    appName = appName,
                    packageName = pkg.packageName,
                    versionName = pkg.versionName ?: "N/A",
                    targetSdk = appInfo.targetSdkVersion,
                    isSystem = isSystem,
                    isSideloaded = isSideloaded,
                    installer = installer,
                    apkSha256 = apkSha,
                    certSha256 = certSha,
                    riskyPermissions = riskyPerms,
                    reasons = reasons,
                    riskScore = clampedScore,
                    riskLevel = level
                )
            )
        }
        return result.sortedByDescending { it.riskScore }
    }

    @Suppress("DEPRECATION")
    private fun getInstaller(pm: PackageManager, packageName: String): String {
        return try {
            val raw = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                pm.getInstallSourceInfo(packageName).installingPackageName
            } else {
                pm.getInstallerPackageName(packageName)
            }
            when {
                raw == null -> "Không rõ / ADB"
                raw in trustedInstallers -> "Google Play"
                else -> raw
            }
        } catch (_: Exception) {
            "Không rõ"
        }
    }

    private fun computeFileSha256(path: String?): String {
        if (path.isNullOrEmpty()) return "N/A"
        return try {
            val file = File(path)
            if (!file.exists() || !file.canRead()) return "Không thể đọc"
            val md = MessageDigest.getInstance("SHA-256")
            FileInputStream(file).use { fis ->
                val buf = ByteArray(16 * 1024)
                var read: Int
                while (fis.read(buf).also { read = it } != -1) {
                    md.update(buf, 0, read)
                }
            }
            md.digest().joinToString("") { "%02x".format(it) }
        } catch (_: Exception) {
            "Lỗi băm"
        }
    }

    @Suppress("DEPRECATION")
    private fun computeCertSha256(pkg: PackageInfo): String {
        return try {
            val sigBytes = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                pkg.signingInfo?.apkContentsSigners?.firstOrNull()?.toByteArray()
            } else {
                pkg.signatures?.firstOrNull()?.toByteArray()
            } ?: return "N/A"
            val md = MessageDigest.getInstance("SHA-256")
            md.digest(sigBytes).joinToString("") { "%02x".format(it) }
        } catch (_: Exception) {
            "N/A"
        }
    }
}
