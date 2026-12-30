package com.sentineldroid.security.scanner

/**
 * Maps static APK permissions, raw IOC needles, manifest traits, and packer indicators
 * to OWASP MASTG v2.0.0 / MASWE weakness categories.
 */
object OwaspMastgChecker {
    fun evaluate(
        declaredPermissions: List<String>,
        iocFindings: List<String>,
        entropy: Double,
        suspiciousEntries: List<String>,
        matchedNeedles: List<String> = emptyList(),
        manifestFlags: List<String> = emptyList(),
        packerDetected: String? = null
    ): List<String> {
        val findings = mutableListOf<String>()
        val permsText = declaredPermissions.joinToString(" ")
        val needleSet = matchedNeedles.map { it.lowercase() }.toSet()
        val combinedText = (iocFindings + matchedNeedles + manifestFlags).joinToString(" ").lowercase()

        fun hasAny(vararg tokens: String): Boolean {
            return tokens.any { token ->
                val lower = token.lowercase()
                lower in needleSet || combinedText.contains(lower)
            }
        }

        // 1. Unsafe Dynamic Code & Fileless Loading
        if (hasAny("DexClassLoader", "InMemoryDexClassLoader", "PathClassLoader", "DelegateLastClassLoader", "memfd_create") ||
            suspiciousEntries.isNotEmpty()
        ) {
            findings.add("[MASWE-0086] Unsafe Dynamic Code Loading: nạp payload/ELF động bên ngoài DEX chính.")
        }

        // 2. Accessibility & Auto-Click RAT Abuse
        if (permsText.contains("BIND_ACCESSIBILITY_SERVICE") ||
            hasAny("AccessibilityService", "performGlobalAction", "dispatchGesture")
        ) {
            findings.add("[MASWE-0068] Accessibility & UI Automation Abuse: nguy cơ đọc màn hình và tự động thao tác chuyển tiền.")
        }

        // 3. OTP / 2FA Notification Interception
        if (permsText.contains("BIND_NOTIFICATION_LISTENER_SERVICE") || hasAny("NotificationListenerService")) {
            findings.add("[MASWE-0053] Notification Interception: nguy cơ đánh cắp mã OTP ngân hàng và tin nhắn 2FA.")
        }

        // 4. Clipboard & Crypto Wallet Clipper
        if (hasAny("getPrimaryClip", "setPrimaryClip", "mnemonic", "clipboard")) {
            findings.add("[MASWE-0052] Clipboard / Wallet Clipper Risk: đọc hoặc tráo địa chỉ ví / cụm từ khôi phục.")
        }

        // 5. Network Traffic / C2 Exposure & Cleartext
        if (hasAny(
                "ngrok.io", "ngrok-free.app", "trycloudflare.com", "workers.dev",
                "api.telegram.org/bot", "discord.com/api/webhooks", "discordapp.com/api/webhooks",
                "webhook.site", "pipedream.net", "pastebin.com/raw", "paste.ee", "onion.ws", ".onion"
            )
        ) {
            findings.add("[MASWE-0050] Suspicious C2 / Exfil Channel: tham chiếu kênh điều khiển hoặc tuồn dữ liệu bên thứ ba.")
        }

        if (hasAny("cleartexttraffic")) {
            findings.add("[MASWE-0047] Cleartext Traffic Permitted: cho phép truyền HTTP không mã hóa dễ bị MITM.")
        }

        // 6. High entropy packing & Anti-Analysis
        if (entropy > 7.65 || packerDetected != null || hasAny("frida-server", "TracerPid", "ro.kernel.qemu")) {
            val detail = packerDetected ?: "Entropy ${"%.2f".format(entropy)}"
            findings.add("[MASWE-0098] Packer / Anti-Analysis Evasion: phát hiện che giấu mã hoặc chống phân tích ($detail).")
        }

        // 7. Surveillance combo (Overlay + SMS / MediaProjection / Audio)
        val hasOverlay = permsText.contains("SYSTEM_ALERT_WINDOW") || hasAny("TYPE_APPLICATION_OVERLAY")
        val hasSms = permsText.contains("SMS") || hasAny("sendTextMessage", "content://sms")
        val hasCapture = hasAny("MediaProjection", "AudioRecord")
        if (hasOverlay && (hasSms || hasCapture)) {
            findings.add("[MASWE-0067] Banking Trojan Overlay Combo: kết hợp cửa sổ vẽ đè với chặn SMS hoặc ghi màn hình.")
        }

        // 8. Root / Privilege Escalation & Shell Execution
        if (hasAny("su -c", "/system/bin/su", "magisk", "chmod 777", "Runtime.getRuntime", "ProcessBuilder")) {
            findings.add("[MASWE-0082] Privilege Escalation / Shell Exec: gọi tiến trình hệ thống hoặc tìm quyền root.")
        }

        // 9. Spyware Telemetry / Keylogging
        if (hasAny("keylogger", "getDeviceId", "getLine1Number", "getSubscriberId", "getLastKnownLocation")) {
            findings.add("[MASWE-0001] Sensitive PII Harvesting: thu thập IMEI, IMSI, số điện thoại, GPS hoặc ghi phím.")
        }

        // 10. Debuggable / Unsigned Manifest Weakness
        if (hasAny("debuggable=true", "thiếu v2/v3", "không tìm thấy khối chữ ký")) {
            findings.add("[MASWE-0088] Weak App Integrity / Debuggable Build: dễ bị chèn mã hoặc khai thác Janus/debug.")
        }

        // 11. Device Admin & Icon Hiding Persistence
        if (permsText.contains("BIND_DEVICE_ADMIN") || hasAny("DeviceAdminReceiver", "setComponentEnabledSetting")) {
            findings.add("[MASWE-0075] Persistence / Stealth Abuse: nguy cơ ẩn icon hoặc khóa quyền gỡ cài đặt.")
        }

        return findings
    }
}
