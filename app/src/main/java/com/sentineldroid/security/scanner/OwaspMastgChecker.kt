package com.sentineldroid.security.scanner

/**
 * Maps static APK permissions, IOC strings, and binary traits to
 * OWASP MASTG v2.0.0 (June 2026) / MASWE weakness categories.
 */
object OwaspMastgChecker {
    fun evaluate(
        declaredPermissions: List<String>,
        iocFindings: List<String>,
        entropy: Double,
        suspiciousEntries: List<String>
    ): List<String> {
        val findings = mutableListOf<String>()
        val permsText = declaredPermissions.joinToString(" ")
        val iocText = iocFindings.joinToString(" ")

        // 1. Unsafe Dynamic Code Loading
        if (iocText.contains("DexClassLoader") || iocText.contains("PathClassLoader") || suspiciousEntries.isNotEmpty()) {
            findings.add("[MASWE] Unsafe Dynamic Code Loading: nạp mã/payload động bên ngoài DEX chính.")
        }

        // 2. Sensitive Data Leaked via Accessibility Services
        if (permsText.contains("BIND_ACCESSIBILITY_SERVICE") || iocText.contains("AccessibilityService")) {
            findings.add("[MASWE] Accessibility Abuse: có thể đọc nội dung màn hình hoặc thao tác thay người dùng.")
        }

        // 3. Improper Use of the Clipboard
        if (iocText.contains("getPrimaryClip") || iocText.contains("clipboard")) {
            findings.add("[MASWE] Improper Clipboard Use: truy cập bộ nhớ tạm (rủi ro đánh cắp OTP / địa chỉ ví).")
        }

        // 4. Network Traffic / C2 Exposure
        if (iocText.contains("ngrok.io") || iocText.contains("trycloudflare.com") ||
            iocText.contains("api.telegram.org") || iocText.contains("webhook.site") ||
            iocText.contains("pastebin.com")
        ) {
            findings.add("[MASWE] Suspicious Network Channel: tham chiếu kênh C2 / tuồn dữ liệu bên thứ ba.")
        }

        // 5. High entropy packing / anti-analysis
        if (entropy > 7.65) {
            findings.add("[MASWE] Binary Obfuscation/Packing: Entropy ${"%.2f".format(entropy)} vượt ngưỡng 7.65.")
        }

        // 6. Surveillance combo (Overlay + SMS / MediaProjection / Audio)
        val hasOverlay = permsText.contains("SYSTEM_ALERT_WINDOW")
        val hasSms = permsText.contains("SMS") || iocText.contains("sendTextMessage")
        val hasCapture = iocText.contains("MediaProjection") || iocText.contains("AudioRecord")
        if (hasOverlay && (hasSms || hasCapture)) {
            findings.add("[MASWE] Trojan Permission Combo: kết hợp Overlay với SMS hoặc ghi âm/ghi hình.")
        }

        return findings
    }
}
