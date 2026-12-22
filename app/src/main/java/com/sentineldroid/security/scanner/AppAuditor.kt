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
        "android.permission.SYSTEM_ALERT_WINDOW" to Pair(20, "Vẽ đè màn hình (Overlay)"),
        "android.permission.REQUEST_INSTALL_PACKAGES" to Pair(20, "Tự cài đặt APK khác"),
        "android.permission.READ_SMS" to Pair(18, "Đọc tin nhắn SMS"),
        "android.permission.RECEIVE_SMS" to Pair(18, "Chặn tin nhắn SMS"),
        "android.permission.SEND_SMS" to Pair(18, "Gửi tin nhắn SMS"),
        "android.permission.READ_CALL_LOG" to Pair(14, "Đọc lịch sử cuộc gọi"),
        "android.permission.RECORD_AUDIO" to Pair(12, "Ghi âm micro"),
        "android.permission.CAMERA" to Pair(8, "Truy cập camera"),
        "android.permission.ACCESS_BACKGROUND_LOCATION" to Pair(14, "Vị trí chạy nền"),
        "android.permission.READ_CONTACTS" to Pair(8, "Đọc danh bạ"),
        "android.permission.PACKAGE_USAGE_STATS" to Pair(14, "Theo dõi app đang mở")
    )

    private val trustedInstallers = setOf(
        "com.android.vending",
        "com.google.android.feedback",
        "com.android.chrome"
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
            val isSideloaded = !isSystem && installer != "com.android.vending" && installer != "Google Play"

            val requestedPerms = pkg.requestedPermissions?.toList() ?: emptyList()
            val riskyPerms = mutableListOf<String>()
            val reasons = mutableListOf<String>()
            var score = 0

            if (isSideloaded) {
                score += 22
                reasons.add("Cài từ nguồn ngoài Play Store ($installer)")
            }

            for (perm in requestedPerms) {
                val info = permissionWeights[perm] ?: continue
                score += info.first
                riskyPerms.add(info.second)
            }

            // Trojan combination heuristics
            val hasSms = requestedPerms.any { it.contains("SMS") }
            val hasAccessibility = "android.permission.BIND_ACCESSIBILITY_SERVICE" in requestedPerms
            val hasOverlay = "android.permission.SYSTEM_ALERT_WINDOW" in requestedPerms
            if (hasAccessibility && (hasSms || hasOverlay)) {
                score += 25
                reasons.add("Tổ hợp quyền giống Banking Trojan / Spyware")
            }
            if (isSideloaded && "android.permission.REQUEST_INSTALL_PACKAGES" in requestedPerms) {
                score += 15
                reasons.add("App ngoài có thể tự tải thêm APK (Dropper)")
            }

            val clampedScore = score.coerceIn(0, 100)
            val level = when {
                clampedScore >= 70 -> RiskLevel.CRITICAL
                clampedScore >= 45 -> RiskLevel.HIGH
                clampedScore >= 20 -> RiskLevel.MEDIUM
                else -> RiskLevel.LOW
            }

            val apkSha = computeFileSha256(appInfo.sourceDir)
            val certSha = computeCertSha256(pkg)

            result.add(
                AuditedApp(
                    appName = appName,
                    packageName = pkg.packageName,
                    versionName = pkg.versionName ?: "N/A",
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
                raw in trustedInstallers && raw == "com.android.vending" -> "Google Play"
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
