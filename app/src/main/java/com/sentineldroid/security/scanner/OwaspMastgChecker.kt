package com.sentineldroid.security.scanner

/**
 * Maps static APK permissions, raw IOC needles, human-readable IOC descriptions,
 * and binary traits to OWASP MASTG v2.0.0 (June 2026) / MASWE weakness categories.
 */
object OwaspMastgChecker {
    fun evaluate(
        declaredPermissions: List<String>,
        iocFindings: List<String>,
        entropy: Double,
        suspiciousEntries: List<String>,
        matchedNeedles: List<String> = emptyList()
    ): List<String> {
        val findings = mutableListOf<String>()
        val permsText = declaredPermissions.joinToString(" ")
        val needleSet = matchedNeedles.map { it.lowercase() }.toSet()
        val combinedText = (iocFindings + matchedNeedles).joinToString(" ").lowercase()

        fun hasAny(vararg tokens: String): Boolean {
            return tokens.any { token ->
                val lower = token.lowercase()
                lower in needleSet || combinedText.contains(lower)
            }
        }

        // 1. Unsafe Dynamic Code Loading
        if (hasAny("DexClassLoader", "InMemoryDexClassLoader", "PathClassLoader") || suspiciousEntries.isNotEmpty()) {
            findings.add("[MASWE] Unsafe Dynamic Code Loading: nạp mã/payload động bên ngoài DEX chính.")
        }

        // 2. Sensitive Data Leaked via Accessibility Services
        if (permsText.contains("BIND_ACCESSIBILITY_SERVICE") || hasAny("AccessibilityService", "Accessibility")) {
            findings.add("[MASWE] Accessibility Abuse: có thể đọc nội dung màn hình hoặc thao tác thay người dùng.")
        }

        // 3. Improper Use of the Clipboard
        if (hasAny("getPrimaryClip", "clipboard")) {
            findings.add("[MASWE] Improper Clipboard Use: truy cập bộ nhớ tạm (rủi ro đánh cắp OTP / địa chỉ ví).")
        }

        // 4. Network Traffic / C2 Exposure
        if (hasAny(
                "ngrok.io", "trycloudflare.com", "api.telegram.org/bot", "telegram bot",
                "discord.com/api/webhooks", "discord webhook", "webhook.site",
                "pastebin.com/raw", "pastebin raw", "paste.ee", "onion.ws"
            )
        ) {
            findings.add("[MASWE] Suspicious Network Channel: tham chiếu kênh C2 / tuồn dữ liệu bên thứ ba.")
        }

        // 5. High entropy packing / anti-analysis
        if (entropy > 7.65) {
            findings.add("[MASWE] Binary Obfuscation/Packing: Entropy ${"%.2f".format(entropy)} vượt ngưỡng 7.65.")
        }

        // 6. Surveillance combo (Overlay + SMS / MediaProjection / Audio)
        val hasOverlay = permsText.contains("SYSTEM_ALERT_WINDOW")
        val hasSms = permsText.contains("SMS") || hasAny("sendTextMessage", "SmsManager")
        val hasCapture = hasAny("MediaProjection", "AudioRecord")
        if (hasOverlay && (hasSms || hasCapture)) {
            findings.add("[MASWE] Trojan Permission Combo: kết hợp Overlay với SMS hoặc ghi âm/ghi hình.")
        }

        // 7. Root / Privilege Escalation & Shell Execution
        if (hasAny("su -c", "/system/bin/su", "magisk", "chmod 777", "Runtime.getRuntime", "Runtime.exec")) {
            findings.add("[MASWE] Privilege Escalation / Shell Exec: gọi lệnh hệ thống hoặc tìm cách chiếm quyền root.")
        }

        // 8. Spyware Telemetry / Keylogging
        if (hasAny("keylogger", "getDeviceId", "getLine1Number", "getLastKnownLocation", "imei")) {
            findings.add("[MASWE] Sensitive PII Collection: tham chiếu thu thập IMEI, SĐT, GPS hoặc ghi phím.")
        }

        // 9. App Cloning / Virtualization Evasion
        if (hasAny("VirtualApp", "DroidPlugin")) {
            findings.add("[MASWE] Virtualization / Plugin Framework: có thể chạy mã độc trong container ẩn.")
        }

        // 10. Device Admin Persistence
        if (permsText.contains("BIND_DEVICE_ADMIN") || hasAny("DeviceAdminReceiver", "Quản trị thiết bị")) {
            findings.add("[MASWE] Device Admin Persistence: nguy cơ khóa máy hoặc cản trở gỡ cài đặt.")
        }

        return findings
    }
}
