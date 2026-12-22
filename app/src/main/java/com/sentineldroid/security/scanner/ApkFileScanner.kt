package com.sentineldroid.security.scanner

import android.content.Context
import android.content.pm.PackageManager
import android.net.Uri
import android.provider.OpenableColumns
import org.json.JSONObject
import java.io.File
import java.io.FileOutputStream
import java.net.HttpURLConnection
import java.net.URL
import java.security.MessageDigest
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
    val owaspFindings: List<String> = emptyList()
)

object ApkFileScanner {
    private val suspiciousAssetExt = listOf(".sh", ".elf", ".jar", ".dex", ".apk", ".bin")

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

    // Expanded YARA-style static IOC rules grouped by threat behavior
    private val iocSignatures = listOf(
        // Dynamic code loading / evasion
        "DexClassLoader" to "[Evasion] Nạp code động (DexClassLoader)",
        "InMemoryDexClassLoader" to "[Evasion] Nạp mã độc trực tiếp trên RAM (InMemoryDexClassLoader)",
        "PathClassLoader" to "[Evasion] Nạp thư viện động (PathClassLoader)",
        "Base64.decode" to "[Evasion] Giải mã chuỗi ẩn Base64",
        // C2 & data exfiltration channels
        "api.telegram.org/bot" to "[Exfil] Tuồn dữ liệu qua Telegram Bot",
        "discord.com/api/webhooks" to "[Exfil] Tuồn dữ liệu qua Discord Webhook",
        "ngrok.io" to "[C2] Đường hầm điều khiển ngrok.io",
        "trycloudflare.com" to "[C2] Đường hầm động trycloudflare.com",
        "webhook.site" to "[Exfil] Gửi dữ liệu về webhook.site",
        "pastebin.com/raw" to "[C2] Tải cấu hình/payload từ pastebin raw",
        "paste.ee" to "[C2] Tải payload từ paste.ee",
        // Shell & root privilege escalation
        "Runtime.getRuntime" to "[Shell] Gọi lệnh hệ thống (Runtime.exec)",
        "su -c" to "[Root] Thử chạy lệnh với quyền root (su -c)",
        "/system/bin/su" to "[Root] Tham chiếu binary su",
        "chmod 777" to "[Shell] Mở quyền thực thi toàn phần (chmod 777)",
        "magisk" to "[Root] Tham chiếu công cụ Magisk",
        // Surveillance, SMS & banking trojan abuse
        "AccessibilityService" to "[Trojan] Tham chiếu dịch vụ Trợ năng (Accessibility)",
        "DeviceAdminReceiver" to "[Trojan] Tham chiếu quyền Quản trị thiết bị",
        "MediaProjection" to "[Spyware] Ghi hình/chụp màn hình (MediaProjection)",
        "getDeviceId" to "[Spyware] Thu thập IMEI / Device ID",
        "getLine1Number" to "[Spyware] Đọc số điện thoại SIM",
        "sendTextMessage" to "[SMS] Gửi SMS ngầm (SmsManager)"
    )

    fun scanUri(context: Context, uri: Uri): FileScanResult {
        val fileName = queryDisplayName(context, uri) ?: "unknown_file"
        val tempFile = File(context.cacheDir, "scan_${System.currentTimeMillis()}.tmp")

        val sha256Md = MessageDigest.getInstance("SHA-256")
        val sha1Md = MessageDigest.getInstance("SHA-1")
        val md5Md = MessageDigest.getInstance("MD5")
        val freq = LongArray(256)
        var totalBytes = 0L

        try {
            context.contentResolver.openInputStream(uri)?.use { input ->
                FileOutputStream(tempFile).use { out ->
                    val buf = ByteArray(16 * 1024)
                    var read: Int
                    while (input.read(buf).also { read = it } != -1) {
                        out.write(buf, 0, read)
                        sha256Md.update(buf, 0, read)
                        sha1Md.update(buf, 0, read)
                        md5Md.update(buf, 0, read)
                        totalBytes += read
                        for (i in 0 until read) {
                            freq[buf[i].toInt() and 0xFF]++
                        }
                    }
                }
            }

            val sha256 = sha256Md.digest().joinToString("") { "%02x".format(it) }
            val sha1 = sha1Md.digest().joinToString("") { "%02x".format(it) }
            val md5 = md5Md.digest().joinToString("") { "%02x".format(it) }
            val sigHit = SignatureDbManager.lookup(md5, sha1, sha256)
            val entropy = computeEntropy(freq, totalBytes)

            val suspiciousEntries = mutableListOf<String>()
            val iocFindings = mutableListOf<String>()
            var isApkOrZip = false

            try {
                ZipInputStream(tempFile.inputStream().buffered()).use { zis ->
                    var entry = zis.nextEntry
                    var inspectedBytes = 0L
                    val foundIocs = mutableSetOf<String>()
                    while (entry != null) {
                        isApkOrZip = true
                        val name = entry.name
                        val lower = name.lowercase()
                        if ((lower.startsWith("assets/") || lower.startsWith("res/raw/")) &&
                            suspiciousAssetExt.any { lower.endsWith(it) }
                        ) {
                            suspiciousEntries.add("Payload ẩn trong $name")
                        }
                        if (lower.endsWith(".dex") || lower.endsWith(".xml") ||
                            lower.endsWith(".sh") || lower.endsWith(".txt") ||
                            lower.endsWith(".so")
                        ) {
                            if (inspectedBytes < 16 * 1024 * 1024) {
                                val content = zis.readBytesLimited(3 * 1024 * 1024)
                                inspectedBytes += content.size
                                val text = String(content, Charsets.ISO_8859_1)
                                for ((needle, desc) in getActiveSignatures()) {
                                    if (needle in text && foundIocs.add(desc)) {
                                        iocFindings.add(desc)
                                    }
                                }
                            }
                        }
                        zis.closeEntry()
                        entry = zis.nextEntry
                    }
                }
            } catch (_: Exception) {
                // Not a valid ZIP/APK archive
            }

            var pkgName: String? = null
            var verName: String? = null
            var declaredPerms = emptyList<String>()
            if (isApkOrZip && fileName.lowercase().endsWith(".apk")) {
                @Suppress("DEPRECATION")
                val pkgInfo = context.packageManager.getPackageArchiveInfo(
                    tempFile.absolutePath,
                    PackageManager.GET_PERMISSIONS
                )
                if (pkgInfo != null) {
                    pkgName = pkgInfo.packageName
                    verName = pkgInfo.versionName ?: "N/A"
                    declaredPerms = pkgInfo.requestedPermissions?.toList() ?: emptyList()
                }
            }

            var score = 0
            if (entropy > 7.65) score += 20
            score += (suspiciousEntries.size * 18).coerceAtMost(36)
            score += (iocFindings.size * 10).coerceAtMost(50)

            val hasAcc = declaredPerms.any { it.contains("BIND_ACCESSIBILITY_SERVICE") }
            val hasSms = declaredPerms.any { it.contains("SMS") }
            val hasOverlay = declaredPerms.any { it.contains("SYSTEM_ALERT_WINDOW") }
            if (hasAcc && (hasSms || hasOverlay)) score += 30
            else if (hasAcc || hasSms) score += 15

            if (sigHit != null) score = 100
            val owaspFindings = OwaspMastgChecker.evaluate(
                declaredPermissions = declaredPerms,
                iocFindings = iocFindings,
                entropy = entropy,
                suspiciousEntries = suspiciousEntries
            )
            val finalScore = score.coerceIn(0, 100)
            val level = when {
                finalScore >= 70 -> RiskLevel.CRITICAL
                finalScore >= 45 -> RiskLevel.HIGH
                finalScore >= 20 -> RiskLevel.MEDIUM
                else -> RiskLevel.LOW
            }

            return FileScanResult(
                fileName = fileName,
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
                owaspFindings = owaspFindings
            )
        } finally {
            tempFile.delete()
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
        val out = java.io.ByteArrayOutputStream()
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
