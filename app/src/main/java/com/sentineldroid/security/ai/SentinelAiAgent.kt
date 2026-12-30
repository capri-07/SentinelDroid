package com.sentineldroid.security.ai

import android.content.Context
import com.sentineldroid.security.posture.DevicePostureChecker
import com.sentineldroid.security.posture.PostureReport
import com.sentineldroid.security.scanner.AppAuditor
import com.sentineldroid.security.scanner.AuditedApp
import com.sentineldroid.security.scanner.FileScanResult
import com.sentineldroid.security.scanner.RiskLevel
import com.sentineldroid.security.vpn.DnsCache
import com.sentineldroid.security.vpn.DoHResolver
import com.sentineldroid.security.vpn.FirewallState
import com.sentineldroid.security.vpn.ThreatBlocklist
import org.json.JSONArray
import org.json.JSONObject
import java.net.HttpURLConnection
import java.net.URL
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

enum class AgentStepState {
    PENDING,
    RUNNING,
    DONE,
    WARN
}

data class AgentStep(
    val id: String,
    val title: String,
    val detail: String,
    val state: AgentStepState
)

enum class AgentActionType {
    ENABLE_VPN,
    ENABLE_DOH,
    ENABLE_ADBLOCK,
    UPDATE_FEEDS,
    DEEP_SCAN_APP,
    OPEN_APP_SETTINGS,
    UNINSTALL_APP,
    OPEN_APPS_TAB,
    OPEN_SYSTEM_TAB
}

data class AgentAction(
    val label: String,
    val type: AgentActionType,
    val targetPackage: String? = null
)

data class AgentReport(
    val timestamp: String,
    val engineMode: String,
    val threatLevel: RiskLevel,
    val headline: String,
    val summary: String,
    val correlations: List<String>,
    val mitreTechniques: List<String> = emptyList(),
    val actions: List<AgentAction>,
    val steps: List<AgentStep>
)

/**
 * Autonomous multi-step AI Security Agent 2.0 for SentinelDroid.
 *
 * Features:
 * 1. Cloud LLM Mode (Gemini REST API with automatic model & thinkingConfig fallback)
 * 2. Offline Heuristic Expert Mode (zero network/key required, MITRE ATT&CK Mobile mapping)
 * 3. Interactive Security Q&A Assistant (answers live device/DNS/APK questions online or offline)
 */
object SentinelAiAgent {
    private const val CONNECT_TIMEOUT_MS = 10_000
    private const val READ_TIMEOUT_MS = 35_000
    const val DEFAULT_MODEL = "gemini-3.5-flash-lite"
    private const val FALLBACK_MODEL = "gemini-2.5-flash"
    const val DEFAULT_THINKING_LEVEL = "high"

    private data class GeminiCallResult(
        val text: String?,
        val usedModel: String = DEFAULT_MODEL,
        val errorLabel: String? = null
    )

    suspend fun runFullAssessment(
        context: Context,
        apiKey: String,
        modelName: String = DEFAULT_MODEL,
        thinkingLevel: String = DEFAULT_THINKING_LEVEL,
        dohEnabled: Boolean,
        adBlockEnabled: Boolean = true,
        feedDomainCount: Int,
        targetFile: FileScanResult? = null,
        onProgress: (List<AgentStep>) -> Unit
    ): AgentReport {
        val steps = mutableListOf(
            AgentStep("posture", "Kiểm tra 11 chỉ số tư thế thiết bị", "Đang chờ...", AgentStepState.PENDING),
            AgentStep("apps", "Kiểm toán ứng dụng & quyền nhạy cảm", "Đang chờ...", AgentStepState.PENDING),
            AgentStep("firewall", "Đối chiếu VPN, DoH, AdBlock & CNAME", "Đang chờ...", AgentStepState.PENDING),
            AgentStep("file", "Phân tích tĩnh APK & Packer", "Đang chờ...", AgentStepState.PENDING),
            AgentStep("reason", "AI Agent 2.0 ánh xạ MITRE & lập phương án", "Đang chờ...", AgentStepState.PENDING)
        )

        fun updateStep(index: Int, detail: String, state: AgentStepState) {
            steps[index] = steps[index].copy(detail = detail, state = state)
            onProgress(steps.toList())
        }

        // Step 1: Device posture
        updateStep(0, "Đang rà Root, ADB, Accessibility, OTP Listener, CA...", AgentStepState.RUNNING)
        val posture: PostureReport = DevicePostureChecker.runChecks(context)
        val failedChecks = posture.checks.filter { !it.passed }
        updateStep(
            0,
            if (failedChecks.isEmpty()) "Tất cả 11 kiểm tra đạt (${posture.score}/100)"
            else "${failedChecks.size} cảnh báo tư thế (${posture.score}/100)",
            if (failedChecks.isEmpty()) AgentStepState.DONE else AgentStepState.WARN
        )

        // Step 2: App audit
        updateStep(1, "Đang soi quyền Trợ năng, OTP, SMS & chữ ký Bloom DB...", AgentStepState.RUNNING)
        val apps: List<AuditedApp> = AppAuditor.auditInstalledApps(context, includeSystem = false)
        val criticalApps = apps.filter { it.riskLevel == RiskLevel.CRITICAL || it.riskLevel == RiskLevel.HIGH }
            .sortedByDescending { it.riskScore }
        val sideloadApps = apps.filter { it.isSideloaded }
        updateStep(
            1,
            "${apps.size} app • ${criticalApps.size} rủi ro cao • ${sideloadApps.size} sideload",
            if (criticalApps.isEmpty()) AgentStepState.DONE else AgentStepState.WARN
        )

        // Step 3: Firewall, DoH & DNS cache telemetry
        updateStep(2, "Đang kiểm tra trạng thái VPN Dual-Stack, DoH & Cache...", AgentStepState.RUNNING)
        val fw = FirewallState.state.value
        val doh = DoHResolver.stats.value
        val cache = DnsCache.stats.value
        val activeFeedCount = maxOf(feedDomainCount, ThreatBlocklist.externalDomainCount())
        val activeAdCount = ThreatBlocklist.externalAdDomainCount()
        val recentBlocked = fw.logs.filter { it.blocked }.take(6).map { it.domain }.distinct()
        updateStep(
            2,
            buildString {
                append(if (fw.isRunning) "VPN bật" else "VPN tắt")
                append(if (dohEnabled) " • DoH (${doh.avgLatencyMs}ms)" else " • UDP")
                if (cache.hits + cache.misses > 0) {
                    append(" • Cache ${cache.hitRatePercent()}%")
                }
                append(" • ${activeFeedCount + activeAdCount} domain")
            },
            if (fw.isRunning && activeFeedCount > 0 && dohEnabled) AgentStepState.DONE else AgentStepState.WARN
        )

        // Step 4: Optional target file inspection
        if (targetFile != null) {
            val packerNote = targetFile.packerDetected?.let { ", $it" } ?: ""
            updateStep(
                3,
                "${targetFile.fileName} (${targetFile.riskScore}/100, entropy ${"%.2f".format(targetFile.entropy)}$packerNote)",
                if (targetFile.riskLevel == RiskLevel.CRITICAL || targetFile.riskLevel == RiskLevel.HIGH) {
                    AgentStepState.WARN
                } else {
                    AgentStepState.DONE
                }
            )
        } else {
            updateStep(3, "Không có file APK đang chọn", AgentStepState.DONE)
        }

        // Step 5: MITRE Mapping + Correlation + AI Reasoning
        val mitre = buildMitreMapping(posture, criticalApps, targetFile)
        val offlineCorrelations = buildCorrelations(
            posture = posture,
            criticalApps = criticalApps,
            sideloadApps = sideloadApps,
            vpnRunning = fw.isRunning,
            dohEnabled = dohEnabled,
            adBlockEnabled = adBlockEnabled,
            feedCount = activeFeedCount,
            recentBlocked = recentBlocked,
            targetFile = targetFile
        )
        val actions = buildActions(
            vpnRunning = fw.isRunning,
            dohEnabled = dohEnabled,
            adBlockEnabled = adBlockEnabled,
            feedCount = activeFeedCount,
            topRiskApp = criticalApps.firstOrNull(),
            hasPostureIssues = failedChecks.isNotEmpty()
        )
        val threatLevel = computeOverallThreat(
            posture = posture,
            criticalApps = criticalApps,
            vpnRunning = fw.isRunning,
            targetFile = targetFile
        )

        val trimmedKey = apiKey.trim()
        val (engineMode, headline, summary) = if (trimmedKey.isNotEmpty()) {
            val requestedModel = modelName.ifBlank { DEFAULT_MODEL }
            updateStep(4, "Đang gửi telemetry ẩn danh cho $requestedModel...", AgentStepState.RUNNING)
            val prompt = buildTelemetryPrompt(
                posture = posture,
                criticalApps = criticalApps,
                sideloadCount = sideloadApps.size,
                vpnRunning = fw.isRunning,
                dohEnabled = dohEnabled,
                adBlockEnabled = adBlockEnabled,
                dohOk = doh.successCount,
                dohAvgMs = doh.avgLatencyMs,
                dohFallback = doh.fallbackCount,
                cacheHitRate = cache.hitRatePercent(),
                feedCount = activeFeedCount,
                blockedQueries = fw.blockedQueries,
                blockedAds = fw.blockedAds,
                totalQueries = fw.totalQueries,
                recentBlocked = recentBlocked,
                mitre = mitre,
                targetFile = targetFile
            )
            val aiCall = callGeminiWithFallback(trimmedKey, requestedModel, thinkingLevel, prompt)
            if (aiCall.text != null) {
                Triple(
                    "${aiCall.usedModel} ($thinkingLevel)",
                    extractHeadline(aiCall.text, threatLevel),
                    aiCall.text.trim()
                )
            } else {
                val fallback = buildOfflineSummary(threatLevel, offlineCorrelations, targetFile, criticalApps.firstOrNull())
                val reason = aiCall.errorLabel ?: "API lỗi"
                Triple(
                    "Offline Agent 2.0 ($reason)",
                    fallback.first,
                    fallback.second
                )
            }
        } else {
            updateStep(4, "Đang suy luận bằng chuyên gia cục bộ & MITRE ATT&CK...", AgentStepState.RUNNING)
            val offline = buildOfflineSummary(threatLevel, offlineCorrelations, targetFile, criticalApps.firstOrNull())
            Triple("Offline Expert Agent 2.0", offline.first, offline.second)
        }

        updateStep(
            4,
            "Hoàn tất ($engineMode)",
            if (threatLevel == RiskLevel.CRITICAL || threatLevel == RiskLevel.HIGH) AgentStepState.WARN else AgentStepState.DONE
        )

        val stamp = SimpleDateFormat("dd/MM HH:mm:ss", Locale.US).format(Date())
        return AgentReport(
            timestamp = stamp,
            engineMode = engineMode,
            threatLevel = threatLevel,
            headline = headline,
            summary = summary,
            correlations = offlineCorrelations,
            mitreTechniques = mitre,
            actions = actions,
            steps = steps.toList()
        )
    }

    /**
     * Interactive Q&A security consultation backed by live device context (Gemini API or Offline Expert).
     */
    fun askSecurityQuestion(
        question: String,
        apiKey: String,
        modelName: String,
        thinkingLevel: String,
        posture: PostureReport,
        auditedApps: List<AuditedApp>,
        dohEnabled: Boolean,
        adBlockEnabled: Boolean,
        feedCount: Int,
        targetFile: FileScanResult?
    ): Pair<String, String> {
        val cleanQ = question.trim()
        if (cleanQ.isEmpty()) {
            return "Offline Expert" to "Hãy nhập câu hỏi bảo mật cần kiểm tra."
        }
        val fw = FirewallState.state.value
        val criticalApps = auditedApps.filter { it.riskLevel == RiskLevel.CRITICAL || it.riskLevel == RiskLevel.HIGH }
        val trimmedKey = apiKey.trim()

        if (trimmedKey.isNotEmpty()) {
            val prompt = buildString {
                appendLine("Bạn là AI Security Agent trong ứng dụng bảo mật Android SentinelDroid v11.0.")
                appendLine("Trả lời trực diện, ngắn gọn bằng tiếng Việt có dấu (3-5 câu, không dùng dấu gạch ngang dài, không markdown rườm rà).")
                appendLine("Bối cảnh thiết bị thực tế hiện tại:")
                appendLine("- Điểm tư thế: ${posture.score}/100, lỗi: ${posture.checks.filter { !it.passed }.map { "${it.title}: ${it.status}" }}")
                appendLine("- VPN chạy: ${fw.isRunning}, DoH: $dohEnabled, AdBlock: $adBlockEnabled, Threat domains: $feedCount, Đã chặn: ${fw.blockedQueries}/${fw.totalQueries} (QC: ${fw.blockedAds})")
                appendLine("- Domain bị chặn gần đây: ${fw.logs.filter { it.blocked }.take(6).map { it.domain }.distinct()}")
                appendLine("- App rủi ro cao (${criticalApps.size}): ${criticalApps.take(5).map { "${it.appName} (${it.packageName}, ${it.riskScore}/100, quyền=${it.riskyPermissions})" }}")
                if (targetFile != null) {
                    appendLine("- File đang quét: ${targetFile.fileName}, điểm=${targetFile.riskScore}/100, packer=${targetFile.packerDetected}, IOC=${targetFile.iocFindings.take(6)}")
                }
                appendLine()
                appendLine("Câu hỏi của người dùng: $cleanQ")
            }
            val res = callGeminiWithFallback(trimmedKey, modelName.ifBlank { DEFAULT_MODEL }, thinkingLevel, prompt)
            if (res.text != null) {
                return res.usedModel to res.text.trim()
            }
        }

        // Rich deterministic Offline Expert Q&A responder
        return "Offline Expert 2.0" to answerOfflineQuestion(
            question = cleanQ,
            posture = posture,
            criticalApps = criticalApps,
            sideloadCount = auditedApps.count { it.isSideloaded },
            vpnRunning = fw.isRunning,
            dohEnabled = dohEnabled,
            adBlockEnabled = adBlockEnabled,
            blockedTotal = fw.blockedQueries,
            blockedAds = fw.blockedAds,
            feedCount = feedCount,
            targetFile = targetFile
        )
    }

    private fun answerOfflineQuestion(
        question: String,
        posture: PostureReport,
        criticalApps: List<AuditedApp>,
        sideloadCount: Int,
        vpnRunning: Boolean,
        dohEnabled: Boolean,
        adBlockEnabled: Boolean,
        blockedTotal: Long,
        blockedAds: Long,
        feedCount: Int,
        targetFile: FileScanResult?
    ): String {
        val q = question.lowercase()
        val failed = posture.checks.filter { !it.passed }

        return when {
            q.contains("otp") || q.contains("ngân hàng") || q.contains("bank") || q.contains("ví") -> {
                val otpRisks = criticalApps.filter { app ->
                    app.riskyPermissions.any { it.contains("Trợ năng") || it.contains("OTP") || it.contains("SMS") || it.contains("Overlay") }
                }
                val postureAcc = failed.filter { it.title.contains("Trợ năng") || it.title.contains("OTP") || it.title.contains("CA") }
                buildString {
                    if (otpRisks.isEmpty() && postureAcc.isEmpty()) {
                        append("Hiện chưa phát hiện ứng dụng bên thứ ba nào lạm dụng tổ hợp quyền chiếm đoạt OTP (Trợ năng + SMS/Đọc thông báo) hoặc chứng chỉ CA lạ. ")
                    } else {
                        if (otpRisks.isNotEmpty()) {
                            append("Cảnh báo bảo vệ OTP: có ${otpRisks.size} ứng dụng giữ quyền nhạy cảm với ngân hàng, đứng đầu là ${otpRisks.first().appName} (${otpRisks.first().riskScore}/100). ")
                        }
                        if (postureAcc.isNotEmpty()) {
                            append("Tư thế hệ thống ghi nhận: ${postureAcc.joinToString("; ") { "${it.title} (${it.status})" }}. ")
                        }
                    }
                    append(if (vpnRunning && dohEnabled) "Tường lửa DoH đang bật giúp chống giả mạo DNS trang ngân hàng." else "Bạn nên bật ngay Tường lửa VPN + DoH để chống chuyển hướng phishing ngân hàng.")
                }
            }
            q.contains("quảng cáo") || q.contains("adblock") || q.contains("tracker") || q.contains("dns") || q.contains("doh") -> {
                buildString {
                    append("Trạng thái lọc mạng: VPN ${if (vpnRunning) "đang bật" else "đang tắt"}, DoH ${if (dohEnabled) "đang mã hóa RFC 8484" else "đang tắt"}, AdBlock ${if (adBlockEnabled) "đang bật" else "đang tắt"}. ")
                    append("Đã chặn tổng cộng $blockedTotal truy vấn (trong đó có $blockedAds quảng cáo/tracker) với $feedCount domain mã độc đã nạp. ")
                    if (!vpnRunning || !adBlockEnabled || feedCount == 0) {
                        append("Để chặn quảng cáo tối đa trên trình duyệt và OEM, hãy bật VPN + AdBlock + CNAME ẩn và bấm Cập nhật Feed ở tab Tường lửa.")
                    } else {
                        append("Nếu có ứng dụng bị lỗi tải nội dung do chặn nhầm, bạn có thể chạm nút Cho phép (Whitelist) ngay trên dòng nhật ký DNS.")
                    }
                }
            }
            q.contains("file") || q.contains("apk") || (targetFile != null && q.contains("cài")) -> {
                if (targetFile == null) {
                    "Chưa có file APK nào được nạp ở tab Quét file. Bạn có thể chọn một file APK hoặc bấm 'Quét sâu APK' ngay trên bất kỳ ứng dụng nào ở tab Ứng dụng."
                } else {
                    buildString {
                        append("File ${targetFile.fileName} đạt mức ${targetFile.riskLevel.label} (${targetFile.riskScore}/100), Entropy ${"%.2f".format(targetFile.entropy)}/8.00. ")
                        targetFile.packerDetected?.let { append("Phát hiện bộ đóng gói $it. ") }
                        if (targetFile.signatureHit != null) {
                            append("CẢNH BÁO ĐỎ: Khớp chữ ký mã độc (${targetFile.signatureHit}), tuyệt đối không cài đặt! ")
                        } else if (targetFile.riskScore >= 45) {
                            append("Ghi nhận ${targetFile.iocFindings.size} dấu hiệu IOC và ${targetFile.owaspFindings.size} cảnh báo OWASP, khuyến nghị không cài đặt nếu không rõ nguồn gốc.")
                        } else {
                            append("Không thấy chữ ký mã độc cục bộ, nhưng hãy đối chiếu thêm VirusTotal trước khi cài.")
                        }
                    }
                }
            }
            else -> {
                buildString {
                    append("Tổng hợp nhanh: Điểm tư thế thiết bị đạt ${posture.score}/100 (${failed.size} mục cần lưu ý), có ${criticalApps.size} ứng dụng rủi ro cao và $sideloadCount ứng dụng cài ngoài Play Store. ")
                    if (criticalApps.isNotEmpty()) {
                        val top = criticalApps.first()
                        append("Ưu tiên số 1 là kiểm tra hoặc quét sâu APK của '${top.appName}' (${top.riskScore}/100). ")
                    }
                    if (!vpnRunning) {
                        append("Hãy bật Tường lửa DNS/DoH để kích hoạt lớp chắn thời gian thực.")
                    } else {
                        append("Lớp chắn VPN/DoH đang hoạt động bình thường.")
                    }
                }
            }
        }
    }

    private fun buildMitreMapping(
        posture: PostureReport,
        criticalApps: List<AuditedApp>,
        targetFile: FileScanResult?
    ): List<String> {
        val tags = LinkedHashSet<String>()
        val iocs = (targetFile?.iocFindings ?: emptyList()).joinToString(" ").lowercase()
        val perms = criticalApps.flatMap { it.riskyPermissions }.joinToString(" ").lowercase()
        val failedTitles = posture.checks.filter { !it.passed }.joinToString(" ") { it.title }.lowercase()

        if (perms.contains("trợ năng") || iocs.contains("accessibility") || iocs.contains("dispatchgesture") || failedTitles.contains("trợ năng")) {
            tags.add("MITRE T1417 • Input Capture / Accessibility")
        }
        if (perms.contains("otp") || iocs.contains("notificationlistener") || failedTitles.contains("otp")) {
            tags.add("MITRE T1517 • Access Notifications / 2FA")
        }
        if (perms.contains("sms") || iocs.contains("sms")) {
            tags.add("MITRE T1582 • SMS Control")
        }
        if (targetFile != null && (targetFile.entropy > 7.65 || targetFile.packerDetected != null || iocs.contains("dexclassloader") || iocs.contains("memfd_create"))) {
            tags.add("MITRE T1406 • Obfuscated / Dynamic Payload")
        }
        if (iocs.contains("[c2]") || iocs.contains("[exfil]")) {
            tags.add("MITRE T1437 • C2 / Webhook Exfiltration")
        }
        if (iocs.contains("clipper") || iocs.contains("mnemonic") || iocs.contains("clipboard")) {
            tags.add("MITRE T1636 • Clipboard / Crypto Theft")
        }
        if (failedTitles.contains("ca ") || failedTitles.contains("mitm")) {
            tags.add("MITRE T1600 • Weaken Encryption / Custom CA")
        }
        if (failedTitles.contains("root") || failedTitles.contains("adb") || iocs.contains("[root]")) {
            tags.add("MITRE T1404 • Privilege Escalation / ADB")
        }
        return tags.toList()
    }

    private fun computeOverallThreat(
        posture: PostureReport,
        criticalApps: List<AuditedApp>,
        vpnRunning: Boolean,
        targetFile: FileScanResult?
    ): RiskLevel {
        if (targetFile?.riskLevel == RiskLevel.CRITICAL) return RiskLevel.CRITICAL
        if (criticalApps.any { it.riskLevel == RiskLevel.CRITICAL }) return RiskLevel.CRITICAL
        if (posture.score < 50 || targetFile?.riskLevel == RiskLevel.HIGH) return RiskLevel.HIGH
        if (criticalApps.isNotEmpty() || !vpnRunning || posture.score < 75) return RiskLevel.MEDIUM
        return RiskLevel.LOW
    }

    private fun buildCorrelations(
        posture: PostureReport,
        criticalApps: List<AuditedApp>,
        sideloadApps: List<AuditedApp>,
        vpnRunning: Boolean,
        dohEnabled: Boolean,
        adBlockEnabled: Boolean,
        feedCount: Int,
        recentBlocked: List<String>,
        targetFile: FileScanResult?
    ): List<String> {
        val list = mutableListOf<String>()

        if (targetFile != null) {
            val iocText = targetFile.iocFindings.joinToString(" ").lowercase()
            val hasEvasion = iocText.contains("dexclassloader") || iocText.contains("inmemory") ||
                iocText.contains("memfd_create") || targetFile.entropy > 7.65 || targetFile.packerDetected != null
            val hasExfil = iocText.contains("telegram") || iocText.contains("discord") ||
                iocText.contains("webhook") || iocText.contains("ngrok") || iocText.contains("onion")
            val hasMasquerade = targetFile.suspiciousEntries.any {
                it.contains("Ngụy trang") || it.contains("Zip Slip") || it.contains("ZIP Bomb")
            }
            targetFile.packerDetected?.let {
                list.add("Phát hiện trình đóng gói mã (Packer): $it che giấu cấu trúc DEX thực.")
            }
            if (hasMasquerade) {
                list.add("Cảnh báo ngụy trang hoặc cấu trúc archive nguy hiểm (double-extension, Zip Slip hoặc ZIP Bomb).")
            }
            if (hasEvasion && hasExfil) {
                list.add("Chuỗi tấn công dropper: file vừa nén/nạp code động vừa có kênh tuồn dữ liệu ra ngoài (C2/Exfil).")
            } else if (targetFile.entropy > 7.65) {
                list.add("File mục tiêu có Entropy cao (${"%.2f".format(targetFile.entropy)}/8.00), nghi bị mã hóa payload.")
            }
            if (targetFile.signatureHit != null) {
                list.add("Khớp chữ ký mã độc: ${targetFile.signatureHit}")
            }
            if (targetFile.owaspFindings.isNotEmpty()) {
                list.add("Ánh xạ OWASP MASTG v2: ${targetFile.owaspFindings.size} điểm yếu bảo mật tĩnh.")
            }
            if (targetFile.virusTotalSummary != null) {
                list.add("Đối chiếu VirusTotal: ${targetFile.virusTotalSummary}")
            }
        }

        if (criticalApps.isNotEmpty()) {
            val top = criticalApps.first()
            list.add("App rủi ro cao nhất: ${top.appName} (${top.riskScore}/100${if (top.isSideloaded) ", cài ngoài Play Store" else ""}).")
        }
        if (sideloadApps.size >= 3) {
            list.add("Có ${sideloadApps.size} ứng dụng cài từ nguồn ngoài, làm tăng bề mặt tấn công dropper.")
        }
        if (!vpnRunning) {
            list.add("Tường lửa DNS cục bộ đang tắt, không thể chặn domain C2/phishing/CNAME ẩn theo thời gian thực.")
        } else {
            if (!dohEnabled) {
                list.add("Tường lửa đang chạy UDP cổng 53 không mã hóa. Nên bật DoH để chống nghe lén và giả mạo DNS.")
            }
            if (!adBlockEnabled) {
                list.add("Lớp chặn quảng cáo & OEM tracker đang tắt.")
            }
        }
        if (feedCount == 0) {
            list.add("Chưa tải blocklist mã độc trực tuyến (URLhaus, Phishing Army, StevenBlack).")
        }
        if (recentBlocked.isNotEmpty()) {
            list.add("Đã chặn truy vấn tới domain rủi ro/tracker: ${recentBlocked.take(3).joinToString(", ")}.")
        }
        val failed = posture.checks.filter { !it.passed }
        if (failed.isNotEmpty()) {
            list.add("Cảnh báo tư thế thiết bị: ${failed.take(3).joinToString(", ") { it.title }}.")
        }

        if (list.isEmpty()) {
            list.add("Không ghi nhận chuỗi rủi ro chéo nào giữa ứng dụng, file và lưu lượng mạng.")
        }
        return list
    }

    private fun buildActions(
        vpnRunning: Boolean,
        dohEnabled: Boolean,
        adBlockEnabled: Boolean,
        feedCount: Int,
        topRiskApp: AuditedApp?,
        hasPostureIssues: Boolean
    ): List<AgentAction> {
        val actions = mutableListOf<AgentAction>()
        if (!vpnRunning) {
            actions.add(AgentAction("Bật tường lửa Liquid Shield", AgentActionType.ENABLE_VPN))
        }
        if (!dohEnabled) {
            actions.add(AgentAction("Bật mã hóa DoH", AgentActionType.ENABLE_DOH))
        }
        if (!adBlockEnabled) {
            actions.add(AgentAction("Bật chặn quảng cáo", AgentActionType.ENABLE_ADBLOCK))
        }
        if (feedCount == 0) {
            actions.add(AgentAction("Tải Threat + AdBlock Feed", AgentActionType.UPDATE_FEEDS))
        }
        if (topRiskApp != null) {
            actions.add(AgentAction("Quét sâu APK ${topRiskApp.appName}", AgentActionType.DEEP_SCAN_APP, topRiskApp.packageName))
            actions.add(AgentAction("Thu hồi quyền ${topRiskApp.appName}", AgentActionType.OPEN_APP_SETTINGS, topRiskApp.packageName))
            if (!topRiskApp.isSystem) {
                actions.add(AgentAction("Gỡ ${topRiskApp.appName}", AgentActionType.UNINSTALL_APP, topRiskApp.packageName))
            }
        }
        if (hasPostureIssues) {
            actions.add(AgentAction("Xem cảnh báo hệ thống", AgentActionType.OPEN_SYSTEM_TAB))
        }
        return actions
    }

    private fun buildOfflineSummary(
        level: RiskLevel,
        correlations: List<String>,
        targetFile: FileScanResult?,
        topRiskApp: AuditedApp?
    ): Pair<String, String> {
        val headline = when (level) {
            RiskLevel.CRITICAL -> "Phát hiện nguy cơ nghiêm trọng, cần xử lý ngay"
            RiskLevel.HIGH -> "Phát hiện dấu hiệu bất thường mức cao"
            RiskLevel.MEDIUM -> "Cần siết lại cấu hình phòng vệ chủ động"
            RiskLevel.LOW -> "Thiết bị đang ở trạng thái bảo vệ tối ưu"
        }
        val body = buildString {
            when {
                targetFile?.riskLevel == RiskLevel.CRITICAL -> {
                    append("Tuyệt đối không cài đặt file ${targetFile.fileName} (${targetFile.riskScore}/100). ")
                    append("Tổ hợp chỉ số Entropy, cấu trúc đóng gói và IOC trùng khớp với mẫu mã độc Android. ")
                }
                topRiskApp != null -> {
                    append("Ưu tiên bấm 'Quét sâu APK' hoặc thu hồi quyền nhạy cảm của ${topRiskApp.appName} (${topRiskApp.riskScore}/100). ")
                }
                else -> {
                    append("Chưa thấy dấu hiệu mã độc rõ ràng trên các ứng dụng người dùng đã cài. ")
                }
            }
            if (correlations.isNotEmpty()) {
                append(correlations.first())
            }
        }
        return headline to body.trim()
    }

    private fun buildTelemetryPrompt(
        posture: PostureReport,
        criticalApps: List<AuditedApp>,
        sideloadCount: Int,
        vpnRunning: Boolean,
        dohEnabled: Boolean,
        adBlockEnabled: Boolean,
        dohOk: Int,
        dohAvgMs: Long,
        dohFallback: Int,
        cacheHitRate: Int,
        feedCount: Int,
        blockedQueries: Long,
        blockedAds: Long,
        totalQueries: Long,
        recentBlocked: List<String>,
        mitre: List<String>,
        targetFile: FileScanResult?
    ): String {
        val sb = StringBuilder()
        sb.appendLine("Bạn là chuyên gia phân tích mã độc Android trong ứng dụng SentinelDroid v11.0.")
        sb.appendLine("Hãy phân tích dữ liệu telemetry ẩn danh dưới đây và trả lời ngắn gọn bằng tiếng Việt có dấu (tối đa 5 câu, không dùng dấu gạch ngang dài, không markdown rườm rà).")
        sb.appendLine("Dòng 1: Kết luận ngắn gọn mức độ rủi ro.")
        sb.appendLine("Các dòng sau: Giải thích chuỗi rủi ro chính (kèm góc nhìn MITRE ATT&CK nếu có) và hành động ưu tiên người dùng cần làm ngay.")
        sb.appendLine()
        sb.appendLine("- Posture score: ${posture.score}/100, failed checks: ${posture.checks.filter { !it.passed }.map { "${it.title}(${it.status})" }}")
        sb.appendLine("- VPN running: $vpnRunning, DoH: $dohEnabled (ok=$dohOk, avgMs=$dohAvgMs, fallback=$dohFallback, cacheHit=$cacheHitRate%), AdBlock: $adBlockEnabled, threat feed domains: $feedCount")
        sb.appendLine("- DNS queries: blocked=$blockedQueries (ads=$blockedAds) / total=$totalQueries, recent blocked=$recentBlocked")
        sb.appendLine("- MITRE Mobile detections: $mitre")
        sb.appendLine("- Sideloaded apps: $sideloadCount, high/critical apps: ${criticalApps.take(5).map { "${it.appName}(${it.riskScore}, sideload=${it.isSideloaded}, perms=${it.riskyPermissions})" }}")
        if (targetFile != null) {
            sb.appendLine("- Target file: ${targetFile.fileName}, size=${targetFile.fileSizeBytes}, score=${targetFile.riskScore}/100, entropy=${"%.2f".format(targetFile.entropy)}, dexCount=${targetFile.dexCount}, packer=${targetFile.packerDetected}")
            sb.appendLine("- Manifest flags: ${targetFile.manifestFlags}")
            sb.appendLine("- Hidden payloads: ${targetFile.suspiciousEntries}")
            sb.appendLine("- IOC findings: ${targetFile.iocFindings}")
            targetFile.signatureHit?.let { sb.appendLine("- Offline Signature DB hit: $it") }
            if (targetFile.owaspFindings.isNotEmpty()) sb.appendLine("- OWASP MASTG v2 findings: ${targetFile.owaspFindings}")
            targetFile.virusTotalSummary?.let { sb.appendLine("- VirusTotal: $it") }
        }
        return sb.toString()
    }

    private fun extractHeadline(text: String, level: RiskLevel): String {
        val firstLine = text.lineSequence().map { it.trim() }.firstOrNull { it.isNotEmpty() }
        if (!firstLine.isNullOrBlank() && firstLine.length <= 95) {
            return firstLine.trimStart('#', '*', '-', ' ')
        }
        return when (level) {
            RiskLevel.CRITICAL -> "AI Agent cảnh báo mức nguy hiểm cao"
            RiskLevel.HIGH -> "AI Agent phát hiện dấu hiệu rủi ro"
            RiskLevel.MEDIUM -> "AI Agent đề xuất tăng cường bảo vệ"
            RiskLevel.LOW -> "AI Agent đánh giá thiết bị an toàn"
        }
    }

    internal fun extractResponseText(body: String): String? {
        val root = JSONObject(body)
        val candidates = root.optJSONArray("candidates") ?: return null
        if (candidates.length() == 0) return null
        val parts = candidates.getJSONObject(0)
            .optJSONObject("content")
            ?.optJSONArray("parts") ?: return null
        if (parts.length() == 0) return null

        val sb = StringBuilder()
        for (i in 0 until parts.length()) {
            val part = parts.optJSONObject(i) ?: continue
            if (part.optBoolean("thought", false)) continue
            val text = part.optString("text", "")
            if (text.isNotEmpty()) {
                if (sb.isNotEmpty()) sb.append('\n')
                sb.append(text)
            }
        }
        return sb.toString().trim().takeIf { it.isNotEmpty() }
    }

    private fun callGeminiWithFallback(
        apiKey: String,
        modelName: String,
        thinkingLevel: String,
        prompt: String
    ): GeminiCallResult {
        val firstTry = callGeminiApi(apiKey, modelName, thinkingLevel, includeThinkingConfig = true, prompt = prompt)
        if (firstTry.text != null) return firstTry

        // Retry without thinkingConfig if model rejected thinkingLevel (HTTP 400)
        if (firstTry.errorLabel?.contains("400") == true) {
            val secondTry = callGeminiApi(apiKey, modelName, thinkingLevel, includeThinkingConfig = false, prompt = prompt)
            if (secondTry.text != null) return secondTry
        }

        // Fallback to gemini-2.5-flash if requested model returned HTTP 404
        if (firstTry.errorLabel?.contains("404") == true && modelName != FALLBACK_MODEL) {
            val fallbackTry = callGeminiApi(apiKey, FALLBACK_MODEL, thinkingLevel, includeThinkingConfig = false, prompt = prompt)
            if (fallbackTry.text != null) return fallbackTry
        }

        return firstTry
    }

    private fun callGeminiApi(
        apiKey: String,
        modelName: String,
        thinkingLevel: String,
        includeThinkingConfig: Boolean,
        prompt: String
    ): GeminiCallResult {
        var conn: HttpURLConnection? = null
        return try {
            val endpoint = "https://generativelanguage.googleapis.com/v1beta/models/$modelName:generateContent?key=$apiKey"
            conn = (URL(endpoint).openConnection() as HttpURLConnection).apply {
                requestMethod = "POST"
                doOutput = true
                connectTimeout = CONNECT_TIMEOUT_MS
                readTimeout = READ_TIMEOUT_MS
                setRequestProperty("Content-Type", "application/json; charset=UTF-8")
                setRequestProperty("User-Agent", "SentinelDroid-Android/11.0")
            }

            val payload = JSONObject().apply {
                put(
                    "contents",
                    JSONArray().put(
                        JSONObject().put(
                            "parts",
                            JSONArray().put(JSONObject().put("text", prompt))
                        )
                    )
                )
                put(
                    "generationConfig",
                    JSONObject().apply {
                        put("maxOutputTokens", 2048)
                        if (includeThinkingConfig) {
                            put(
                                "thinkingConfig",
                                JSONObject().put("thinkingLevel", thinkingLevel)
                            )
                        }
                    }
                )
            }

            conn.outputStream.use { out ->
                out.write(payload.toString().toByteArray(Charsets.UTF_8))
                out.flush()
            }

            val code = conn.responseCode
            if (code !in 200..299) {
                val errLabel = when (code) {
                    401, 403 -> "API Key sai/bị chặn (HTTP $code)"
                    429 -> "Vượt hạn mức API (HTTP 429)"
                    404 -> "Model không tồn tại (HTTP 404)"
                    else -> "API lỗi HTTP $code"
                }
                return GeminiCallResult(text = null, usedModel = modelName, errorLabel = errLabel)
            }

            val body = conn.inputStream.bufferedReader(Charsets.UTF_8).use { it.readText() }
            val text = extractResponseText(body)
            if (text != null) {
                GeminiCallResult(text = text, usedModel = modelName)
            } else {
                GeminiCallResult(text = null, usedModel = modelName, errorLabel = "Phản hồi AI rỗng")
            }
        } catch (_: java.net.SocketTimeoutException) {
            GeminiCallResult(text = null, usedModel = modelName, errorLabel = "API timeout")
        } catch (_: Exception) {
            GeminiCallResult(text = null, usedModel = modelName, errorLabel = "Lỗi kết nối AI")
        } finally {
            conn?.disconnect()
        }
    }
}
