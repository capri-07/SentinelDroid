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
    AUTO_HARDEN_ALL,
    ENABLE_VPN,
    ENABLE_DOH,
    ENABLE_ADBLOCK,
    UPDATE_FEEDS,
    BLOCK_APK_DOMAINS,
    DEEP_SCAN_APP,
    OPEN_APP_SETTINGS,
    UNINSTALL_APP,
    OPEN_APPS_TAB,
    OPEN_SYSTEM_TAB
}

data class AgentAction(
    val label: String,
    val type: AgentActionType,
    val targetPackage: String? = null,
    val targetDomains: List<String> = emptyList()
)

data class AgentPlaybookItem(
    val priority: String,
    val title: String,
    val detail: String
)

data class AiChatTurn(
    val id: Long,
    val question: String,
    val answer: String,
    val engine: String,
    val timestamp: String
)

data class AgentReport(
    val timestamp: String,
    val engineMode: String,
    val threatLevel: RiskLevel,
    val headline: String,
    val summary: String,
    val correlations: List<String>,
    val mitreTechniques: List<String> = emptyList(),
    val playbook: List<AgentPlaybookItem> = emptyList(),
    val actions: List<AgentAction>,
    val steps: List<AgentStep>
)

/**
 * Autonomous Multi-Layer AI Security Agent 3.0 for SentinelDroid v12.0.
 *
 * Capabilities:
 * 1. Cloud LLM Engine (Gemini 2.5 Flash / Pro / Lite with thinkingBudget + automatic 3-tier model fallback)
 * 2. Offline Heuristic Expert 3.0 (zero network/key required, MITRE ATT&CK Mobile v15 + P0/P1/P2 Playbook)
 * 3. Cross-Layer Telemetry Correlator (APK embedded domains <-> Live DNS Firewall logs <-> Granted permissions)
 * 4. Multi-Turn Interactive Q&A Assistant aware of live apps, DNS logs, posture checks, and scanned APKs
 */
object SentinelAiAgent {
    private const val CONNECT_TIMEOUT_MS = 10_000
    private const val READ_TIMEOUT_MS = 35_000
    const val DEFAULT_MODEL = "gemini-2.5-flash"
    private const val FALLBACK_MODEL_1 = "gemini-2.5-flash"
    private const val FALLBACK_MODEL_2 = "gemini-2.0-flash"
    const val DEFAULT_THINKING_LEVEL = "medium"

    private data class GeminiCallResult(
        val text: String?,
        val usedModel: String = DEFAULT_MODEL,
        val errorLabel: String? = null
    )

    /**
     * Quick live verification of a Gemini API Key and selected model in Settings.
     */
    fun testApiKey(apiKey: String, modelName: String): Pair<Boolean, String> {
        val cleanKey = apiKey.trim()
        if (cleanKey.isEmpty()) {
            return false to "Hãy nhập Gemini API Key trước khi kiểm tra."
        }
        val model = normalizeModel(modelName)
        val started = System.currentTimeMillis()
        val res = callGeminiWithFallback(
            apiKey = cleanKey,
            modelName = model,
            thinkingLevel = "low",
            prompt = "Chỉ trả lời đúng 2 từ: KẾT NỐI OK"
        )
        val elapsed = (System.currentTimeMillis() - started).coerceAtLeast(1L)
        return if (res.text != null) {
            true to "Kết nối thành công tới ${res.usedModel} ($elapsed ms)"
        } else {
            false to "Kiểm tra thất bại: ${res.errorLabel ?: "Không kết nối được Gemini API"}"
        }
    }

    suspend fun runFullAssessment(
        context: Context,
        apiKey: String,
        modelName: String = DEFAULT_MODEL,
        thinkingLevel: String = DEFAULT_THINKING_LEVEL,
        dohEnabled: Boolean,
        dohStrictMode: Boolean = false,
        adBlockEnabled: Boolean = true,
        feedDomainCount: Int,
        targetFile: FileScanResult? = null,
        onProgress: (List<AgentStep>) -> Unit
    ): AgentReport {
        val steps = mutableListOf(
            AgentStep("posture", "Kiểm tra 14 lớp tư thế thiết bị", "Đang chờ...", AgentStepState.PENDING),
            AgentStep("apps", "Kiểm toán ứng dụng & quyền đã cấp thực tế", "Đang chờ...", AgentStepState.PENDING),
            AgentStep("firewall", "Đối chiếu VPN Dual-Stack, DoH, DNSSEC & CNAME", "Đang chờ...", AgentStepState.PENDING),
            AgentStep("file", "Phân tích tĩnh APK, X.509 & Domain nhúng", "Đang chờ...", AgentStepState.PENDING),
            AgentStep("reason", "AI Agent 3.0 ánh xạ MITRE v15 & lập Playbook", "Đang chờ...", AgentStepState.PENDING)
        )

        fun updateStep(index: Int, detail: String, state: AgentStepState) {
            steps[index] = steps[index].copy(detail = detail, state = state)
            onProgress(steps.toList())
        }

        // Step 1: 14-layer Device posture
        updateStep(0, "Đang rà Root, Device Admin, MITM Proxy, ADB Wi-Fi, CA...", AgentStepState.RUNNING)
        val posture: PostureReport = DevicePostureChecker.runChecks(context)
        val failedChecks = posture.checks.filter { !it.passed }
        updateStep(
            0,
            if (failedChecks.isEmpty()) "Đạt 14/14 lớp bảo vệ (${posture.score}/100)"
            else "${failedChecks.size} cảnh báo tư thế (${posture.score}/100)",
            if (failedChecks.isEmpty()) AgentStepState.DONE else AgentStepState.WARN
        )

        // Step 2: App audit with granted-permission distinction
        updateStep(1, "Đang soi quyền đã cấp, app ẩn icon, Debug Cert & Bloom DB...", AgentStepState.RUNNING)
        val apps: List<AuditedApp> = AppAuditor.auditInstalledApps(context, includeSystem = false)
        val criticalApps = apps.filter { it.riskLevel == RiskLevel.CRITICAL || it.riskLevel == RiskLevel.HIGH }
            .sortedByDescending { it.riskScore }
        val sideloadApps = apps.filter { it.isSideloaded }
        val hiddenApps = apps.filter { it.isHiddenIcon }
        updateStep(
            1,
            "${apps.size} app • ${criticalApps.size} rủi ro cao • ${sideloadApps.size} sideload" +
                (if (hiddenApps.isNotEmpty()) " • ${hiddenApps.size} ẩn icon" else ""),
            if (criticalApps.isEmpty() && hiddenApps.isEmpty()) AgentStepState.DONE else AgentStepState.WARN
        )

        // Step 3: Firewall, DoH, DNSSEC & DNS cache telemetry
        updateStep(2, "Đang phân tích lưu lượng DNS, DoH Strict, DNSSEC & Cache...", AgentStepState.RUNNING)
        val fw = FirewallState.state.value
        val doh = DoHResolver.stats.value
        val cache = DnsCache.stats.value
        val activeFeedCount = maxOf(feedDomainCount, ThreatBlocklist.externalDomainCount())
        val activeAdCount = ThreatBlocklist.externalAdDomainCount()
        val recentBlocked = fw.logs.filter { it.blocked }.take(8).map { it.domain }.distinct()
        updateStep(
            2,
            buildString {
                append(if (fw.isRunning) "VPN bật" else "VPN tắt")
                append(
                    when {
                        dohEnabled && dohStrictMode -> " • DoH Strict (${doh.avgLatencyMs}ms)"
                        dohEnabled -> " • DoH (${doh.avgLatencyMs}ms)"
                        else -> " • UDP"
                    }
                )
                if (cache.hits + cache.misses > 0) {
                    append(" • Cache ${cache.hitRatePercent()}%")
                }
                append(" • ${(activeFeedCount + activeAdCount) / 1000}k luật")
            },
            if (fw.isRunning && activeFeedCount > 0 && dohEnabled) AgentStepState.DONE else AgentStepState.WARN
        )

        // Step 4: Target file + Cross-layer DNS overlap check
        val dnsDomainsSeen = fw.logs.map { it.domain }.toSet()
        val overlappingApkDomains = if (targetFile != null) {
            targetFile.extractedDomains.filter { dom ->
                dnsDomainsSeen.any { seen -> seen == dom || seen.endsWith(".$dom") }
            }
        } else {
            emptyList()
        }

        if (targetFile != null) {
            val extra = buildList {
                targetFile.packerDetected?.let { add(it) }
                if (targetFile.isDebugCert) add("Debug Cert")
                if (targetFile.flaggedDomains.isNotEmpty()) add("${targetFile.flaggedDomains.size} domain bị gắn cờ")
            }.joinToString(", ")
            updateStep(
                3,
                "${targetFile.fileName} (${targetFile.riskScore}/100${if (extra.isNotEmpty()) ", $extra" else ""})",
                if (targetFile.riskLevel == RiskLevel.CRITICAL || targetFile.riskLevel == RiskLevel.HIGH || targetFile.flaggedDomains.isNotEmpty()) {
                    AgentStepState.WARN
                } else {
                    AgentStepState.DONE
                }
            )
        } else {
            updateStep(3, "Không có file APK đang chọn", AgentStepState.DONE)
        }

        // Step 5: MITRE v15 Mapping + Playbook + Correlation + AI Reasoning
        val mitre = buildMitreMapping(posture, criticalApps, targetFile)
        val offlineCorrelations = buildCorrelations(
            posture = posture,
            criticalApps = criticalApps,
            sideloadApps = sideloadApps,
            hiddenApps = hiddenApps,
            vpnRunning = fw.isRunning,
            dohEnabled = dohEnabled,
            adBlockEnabled = adBlockEnabled,
            feedCount = activeFeedCount,
            recentBlocked = recentBlocked,
            overlappingApkDomains = overlappingApkDomains,
            targetFile = targetFile
        )
        val playbook = buildPlaybook(
            posture = posture,
            criticalApps = criticalApps,
            vpnRunning = fw.isRunning,
            dohEnabled = dohEnabled,
            adBlockEnabled = adBlockEnabled,
            feedCount = activeFeedCount,
            targetFile = targetFile
        )
        val actions = buildActions(
            vpnRunning = fw.isRunning,
            dohEnabled = dohEnabled,
            adBlockEnabled = adBlockEnabled,
            feedCount = activeFeedCount,
            topRiskApp = criticalApps.firstOrNull(),
            hasPostureIssues = failedChecks.isNotEmpty(),
            targetFile = targetFile
        )
        val threatLevel = computeOverallThreat(
            posture = posture,
            criticalApps = criticalApps,
            vpnRunning = fw.isRunning,
            targetFile = targetFile
        )

        val trimmedKey = apiKey.trim()
        val (engineMode, headline, summary) = if (trimmedKey.isNotEmpty()) {
            val requestedModel = normalizeModel(modelName)
            updateStep(4, "Đang gửi telemetry ẩn danh cho $requestedModel...", AgentStepState.RUNNING)
            val prompt = buildTelemetryPrompt(
                posture = posture,
                criticalApps = criticalApps,
                sideloadCount = sideloadApps.size,
                hiddenCount = hiddenApps.size,
                vpnRunning = fw.isRunning,
                dohEnabled = dohEnabled,
                dohStrictMode = dohStrictMode,
                adBlockEnabled = adBlockEnabled,
                dohOk = doh.successCount,
                dohAvgMs = doh.avgLatencyMs,
                dohFallback = doh.fallbackCount,
                dnssecCount = fw.dnssecVerified,
                cacheHitRate = cache.hitRatePercent(),
                feedCount = activeFeedCount,
                blockedQueries = fw.blockedQueries,
                blockedAds = fw.blockedAds,
                blockedTrackers = fw.blockedTrackers,
                totalQueries = fw.totalQueries,
                recentBlocked = recentBlocked,
                overlappingApkDomains = overlappingApkDomains,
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
                    "Offline Agent 3.0 ($reason)",
                    fallback.first,
                    fallback.second
                )
            }
        } else {
            updateStep(4, "Đang suy luận bằng chuyên gia cục bộ 3.0 & MITRE v15...", AgentStepState.RUNNING)
            val offline = buildOfflineSummary(threatLevel, offlineCorrelations, targetFile, criticalApps.firstOrNull())
            Triple("Offline Expert Agent 3.0", offline.first, offline.second)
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
            playbook = playbook,
            actions = actions,
            steps = steps.toList()
        )
    }

    /**
     * Multi-turn interactive security Q&A backed by live device context (Gemini API or Offline Expert 3.0).
     */
    fun askSecurityQuestion(
        question: String,
        history: List<AiChatTurn> = emptyList(),
        apiKey: String,
        modelName: String,
        thinkingLevel: String,
        posture: PostureReport,
        auditedApps: List<AuditedApp>,
        dohEnabled: Boolean,
        adBlockEnabled: Boolean,
        feedCount: Int,
        targetFile: FileScanResult?
    ): AiChatTurn {
        val cleanQ = question.trim()
        val stamp = SimpleDateFormat("HH:mm:ss", Locale.US).format(Date())
        val turnId = System.currentTimeMillis()
        if (cleanQ.isEmpty()) {
            return AiChatTurn(turnId, cleanQ, "Hãy nhập câu hỏi bảo mật cần kiểm tra.", "Offline Expert 3.0", stamp)
        }
        val fw = FirewallState.state.value
        val criticalApps = auditedApps.filter { it.riskLevel == RiskLevel.CRITICAL || it.riskLevel == RiskLevel.HIGH }
        val trimmedKey = apiKey.trim()

        if (trimmedKey.isNotEmpty()) {
            val prompt = buildString {
                appendLine("Bạn là AI Security Agent 3.0 trong ứng dụng bảo mật Android SentinelDroid v12.0.")
                appendLine("Trả lời trực diện, chính xác bằng tiếng Việt có dấu (3-6 câu, dễ hiểu, không markdown rườm rà, không dùng dấu gạch ngang dài).")
                appendLine("Bối cảnh thiết bị thực tế hiện tại:")
                appendLine("- Điểm tư thế 14 lớp: ${posture.score}/100, cảnh báo: ${posture.checks.filter { !it.passed }.map { "${it.title}: ${it.status}" }}")
                appendLine("- VPN: ${fw.isRunning} (${fw.activeNetworkLabel}), DoH: $dohEnabled (Strict=${fw.dohStrictActive}), AdBlock: $adBlockEnabled, Threat domains: $feedCount")
                appendLine("- DNS: chặn ${fw.blockedQueries}/${fw.totalQueries} (QC=${fw.blockedAds}, Tracker=${fw.blockedTrackers}, DNSSEC=${fw.dnssecVerified})")
                appendLine("- Top domain bị chặn: ${fw.topBlockedDomains.take(5).map { "${it.first}(${it.second})" }}")
                appendLine("- App rủi ro cao (${criticalApps.size}): ${criticalApps.take(6).map { "${it.appName} (${it.packageName}, ${it.riskScore}/100, đã cấp=${it.grantedRiskyPermissions}, ẩnIcon=${it.isHiddenIcon})" }}")
                if (targetFile != null) {
                    appendLine("- File APK đang chọn: ${targetFile.fileName}, điểm=${targetFile.riskScore}/100, cert=${targetFile.certSubject}, debugCert=${targetFile.isDebugCert}, packer=${targetFile.packerDetected}, domainCờ=${targetFile.flaggedDomains.take(5)}, IOC=${targetFile.iocFindings.take(6)}")
                }
                if (history.isNotEmpty()) {
                    appendLine()
                    appendLine("Lịch sử hội thoại gần nhất:")
                    history.takeLast(4).forEach { turn ->
                        appendLine("Người dùng: ${turn.question}")
                        appendLine("AI: ${turn.answer}")
                    }
                }
                appendLine()
                appendLine("Câu hỏi mới của người dùng: $cleanQ")
            }
            val res = callGeminiWithFallback(trimmedKey, normalizeModel(modelName), thinkingLevel, prompt)
            if (res.text != null) {
                return AiChatTurn(turnId, cleanQ, res.text.trim(), res.usedModel, stamp)
            }
        }

        val offlineReply = answerOfflineQuestion(
            question = cleanQ,
            posture = posture,
            auditedApps = auditedApps,
            criticalApps = criticalApps,
            vpnRunning = fw.isRunning,
            dohEnabled = dohEnabled,
            adBlockEnabled = adBlockEnabled,
            blockedTotal = fw.blockedQueries,
            blockedAds = fw.blockedAds,
            blockedTrackers = fw.blockedTrackers,
            dnssecCount = fw.dnssecVerified,
            topBlocked = fw.topBlockedDomains,
            recentLogs = fw.logs.take(40).map { it.domain to it.reason },
            feedCount = feedCount,
            targetFile = targetFile
        )
        return AiChatTurn(turnId, cleanQ, offlineReply, "Offline Expert 3.0", stamp)
    }

    private fun answerOfflineQuestion(
        question: String,
        posture: PostureReport,
        auditedApps: List<AuditedApp>,
        criticalApps: List<AuditedApp>,
        vpnRunning: Boolean,
        dohEnabled: Boolean,
        adBlockEnabled: Boolean,
        blockedTotal: Long,
        blockedAds: Long,
        blockedTrackers: Long,
        dnssecCount: Long,
        topBlocked: List<Pair<String, Int>>,
        recentLogs: List<Pair<String, String>>,
        feedCount: Int,
        targetFile: FileScanResult?
    ): String {
        val q = question.lowercase()
        val failed = posture.checks.filter { !it.passed }

        // Direct app name or package inquiry
        val matchedApp = auditedApps.firstOrNull { app ->
            app.appName.length >= 3 && (q.contains(app.appName.lowercase()) || q.contains(app.packageName.lowercase()))
        }
        if (matchedApp != null) {
            return buildString {
                append("Ứng dụng '${matchedApp.appName}' (${matchedApp.packageName}) đang ở mức ${matchedApp.riskLevel.label} (${matchedApp.riskScore}/100), nguồn cài: ${matchedApp.installer}. ")
                if (matchedApp.grantedRiskyPermissions.isNotEmpty()) {
                    append("Quyền nhạy cảm ĐANG ĐƯỢC CẤP: ${matchedApp.grantedRiskyPermissions.joinToString(", ")}. ")
                }
                if (matchedApp.isHiddenIcon) append("Cảnh báo: App này ẩn biểu tượng khỏi màn hình chính. ")
                if (matchedApp.isDebugCert) append("Cảnh báo: Ký bằng khóa Android Debug. ")
                if (matchedApp.reasons.isNotEmpty()) {
                    append("Lý do chính: ${matchedApp.reasons.take(3).joinToString("; ")}. ")
                }
                append("Bạn có thể bấm 'Quét sâu APK' ở tab Ứng dụng để soi DEX, chứng chỉ và domain nhúng bên trong.")
            }
        }

        // Direct domain inquiry from recent DNS logs
        val matchedLog = recentLogs.firstOrNull { (dom, _) -> dom.length >= 4 && q.contains(dom.lowercase()) }
        if (matchedLog != null) {
            return "Tên miền '${matchedLog.first}' xuất hiện trong nhật ký DNS gần đây với trạng thái: ${matchedLog.second}. Bạn có thể bấm nút Chặn hoặc Whitelist trực tiếp trên dòng log ở tab Tường lửa."
        }

        return when {
            q.contains("otp") || q.contains("ngân hàng") || q.contains("bank") || q.contains("ví") -> {
                val otpRisks = criticalApps.filter { app ->
                    app.riskyPermissions.any { it.contains("Trợ năng") || it.contains("OTP") || it.contains("SMS") || it.contains("Overlay") }
                }
                val postureAcc = failed.filter {
                    it.title.contains("Trợ năng") || it.title.contains("OTP") || it.title.contains("CA") || it.title.contains("Proxy") || it.title.contains("Admin")
                }
                buildString {
                    if (otpRisks.isEmpty() && postureAcc.isEmpty()) {
                        append("Chưa phát hiện ứng dụng bên thứ ba nào giữ tổ hợp quyền chiếm đoạt OTP (Trợ năng + SMS/Thông báo), Device Admin lạ hay chứng chỉ CA/Proxy MITM. ")
                    } else {
                        if (otpRisks.isNotEmpty()) {
                            val top = otpRisks.first()
                            append("Cảnh báo bảo vệ OTP: có ${otpRisks.size} app giữ quyền nhạy cảm với ngân hàng, cao nhất là ${top.appName} (${top.riskScore}/100, đã cấp ${top.grantedRiskyPermissions.size} quyền). ")
                        }
                        if (postureAcc.isNotEmpty()) {
                            append("Tư thế hệ thống cảnh báo: ${postureAcc.joinToString("; ") { "${it.title} (${it.status})" }}. ")
                        }
                    }
                    append(if (vpnRunning && dohEnabled) "Tường lửa DoH đang bật giúp chống giả mạo DNS trang ngân hàng." else "Nên bật ngay Tường lửa Liquid Shield + DoH Strict để bảo vệ giao dịch.")
                }
            }
            q.contains("quảng cáo") || q.contains("adblock") || q.contains("tracker") || q.contains("dns") || q.contains("doh") || q.contains("vpn") -> {
                buildString {
                    append("Lớp mạng: VPN ${if (vpnRunning) "đang bật" else "đang tắt"}, DoH ${if (dohEnabled) "mã hóa RFC 8484" else "tắt"}, AdBlock ${if (adBlockEnabled) "bật" else "tắt"}. ")
                    append("Đã chặn $blockedTotal truy vấn (QC: $blockedAds, Tracker: $blockedTrackers), xác thực $dnssecCount bản ghi DNSSEC với $feedCount domain mã độc. ")
                    if (topBlocked.isNotEmpty()) {
                        append("Domain bị chặn nhiều nhất: ${topBlocked.first().first} (${topBlocked.first().second} lần). ")
                    }
                    append("Mẹo: Vào tab Tường lửa bấm 'Đo tất cả DoH' để chọn máy chủ nhanh nhất, hoặc dùng nút Tạm nghỉ 5p trên thông báo nếu cần mở link QC.")
                }
            }
            q.contains("file") || q.contains("apk") || (targetFile != null && q.contains("cài")) -> {
                if (targetFile == null) {
                    "Chưa có file APK nào được quét ở tab Quét file. Hãy chọn 1 file APK hoặc bấm 'Quét sâu APK' ngay trên từng ứng dụng ở tab Ứng dụng."
                } else {
                    buildString {
                        append("File ${targetFile.fileName} đạt mức ${targetFile.riskLevel.label} (${targetFile.riskScore}/100), Entropy ${"%.2f".format(targetFile.entropy)}/8.00")
                        targetFile.detectedFramework?.let { append(", lõi $it") }
                        append(". ")
                        targetFile.packerDetected?.let { append("Phát hiện Packer $it. ") }
                        if (targetFile.isDebugCert) append("Cảnh báo: Ký bằng Android Debug Cert. ")
                        if (targetFile.flaggedDomains.isNotEmpty()) {
                            append("Phát hiện ${targetFile.flaggedDomains.size} domain khả nghi nhúng trong APK (${targetFile.flaggedDomains.first().first}). ")
                        }
                        if (targetFile.signatureHit != null) {
                            append("CẢNH BÁO ĐỎ: Khớp chữ ký mã độc (${targetFile.signatureHit}), tuyệt đối không cài đặt!")
                        } else if (targetFile.riskScore >= 45) {
                            append("Ghi nhận ${targetFile.iocFindings.size} IOC và ${targetFile.owaspFindings.size} điểm yếu OWASP, khuyến nghị không cài nếu không tin cậy.")
                        } else {
                            append("Không thấy chữ ký mã độc cục bộ; nên đối chiếu thêm VirusTotal trước khi cài.")
                        }
                    }
                }
            }
            q.contains("pin") || q.contains("nặng") || q.contains("chậm") || q.contains("lag") -> {
                "SentinelDroid chỉ lọc gói DNS qua đường hầm TUN cục bộ (không chuyển tiếp toàn bộ lưu lượng video/dữ liệu qua server từ xa), dùng DoH TLS Keep-Alive + Negative Cache + Single-Flight gộp truy vấn trùng nên rất nhẹ pin và giữ tốc độ mạng tối đa. Nếu muốn nhanh hơn nữa, hãy chạy 'Đo tất cả DoH' để chọn máy chủ có độ trễ thấp nhất."
            }
            else -> {
                val sideloadCount = auditedApps.count { it.isSideloaded }
                buildString {
                    append("Tổng hợp nhanh: Tư thế thiết bị 14 lớp đạt ${posture.score}/100 (${failed.size} mục cần xem), có ${criticalApps.size} app rủi ro cao và $sideloadCount app sideload. ")
                    if (criticalApps.isNotEmpty()) {
                        val top = criticalApps.first()
                        append("Ưu tiên số 1: kiểm tra '${top.appName}' (${top.riskScore}/100, ${top.grantedRiskyPermissions.size} quyền nhạy cảm đã cấp). ")
                    }
                    if (!vpnRunning) {
                        append("Bấm nút 'Gia cố toàn diện 1 chạm' để kích hoạt ngay VPN, DoH, AdBlock và cập nhật bộ lọc.")
                    } else {
                        append("Lá chắn Liquid Shield đang hoạt động ổn định.")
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
        if (iocs.contains("dispatchgesture") || iocs.contains("action_click") || iocs.contains("virtualdisplay")) {
            tags.add("MITRE T1516 • Input Injection / HVNC")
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
        if (iocs.contains("[c2]") || iocs.contains("[exfil]") || (targetFile?.flaggedDomains?.isNotEmpty() == true)) {
            tags.add("MITRE T1437 • C2 / Webhook Exfiltration")
        }
        if (iocs.contains("clipper") || iocs.contains("mnemonic") || iocs.contains("clipboard") || iocs.contains("crypto-drainer")) {
            tags.add("MITRE T1636 • Clipboard / Crypto Theft")
        }
        if (failedTitles.contains("ca ") || failedTitles.contains("proxy") || iocs.contains("tls-bypass")) {
            tags.add("MITRE T1600 • Weaken Encryption / MITM")
        }
        if (failedTitles.contains("admin") || perms.contains("device admin") || iocs.contains("deviceadmin") || iocs.contains("locknow")) {
            tags.add("MITRE T1626 • Abuse Device Admin")
        }
        if (criticalApps.any { it.isHiddenIcon } || iocs.contains("setcomponentenabledsetting")) {
            tags.add("MITRE T1628 • Hide App Icon / Stealth")
        }
        if (failedTitles.contains("root") || failedTitles.contains("adb") || iocs.contains("[root]")) {
            tags.add("MITRE T1404 • Privilege Escalation / ADB")
        }
        return tags.toList()
    }

    private fun buildPlaybook(
        posture: PostureReport,
        criticalApps: List<AuditedApp>,
        vpnRunning: Boolean,
        dohEnabled: Boolean,
        adBlockEnabled: Boolean,
        feedCount: Int,
        targetFile: FileScanResult?
    ): List<AgentPlaybookItem> {
        val list = mutableListOf<AgentPlaybookItem>()

        if (targetFile != null && (targetFile.riskLevel == RiskLevel.CRITICAL || targetFile.signatureHit != null)) {
            list.add(
                AgentPlaybookItem(
                    priority = "P0",
                    title = "Cách ly file ${targetFile.fileName}",
                    detail = "Tuyệt đối không cài đặt APK này (${targetFile.riskScore}/100). Chặn các domain nhúng và xóa file gốc ngay."
                )
            )
        }

        val urgentPosture = posture.checks.filter { !it.passed && it.penalty >= 15 }
        if (urgentPosture.isNotEmpty()) {
            list.add(
                AgentPlaybookItem(
                    priority = "P0",
                    title = "Xử lý ${urgentPosture.size} lỗ hổng tư thế nghiêm trọng",
                    detail = urgentPosture.joinToString("; ") { "${it.title}: ${it.status}" }
                )
            )
        }

        val topCritical = criticalApps.firstOrNull { it.riskLevel == RiskLevel.CRITICAL }
        if (topCritical != null) {
            list.add(
                AgentPlaybookItem(
                    priority = "P0",
                    title = "Kiểm tra ngay ${topCritical.appName}",
                    detail = "Điểm ${topCritical.riskScore}/100, đã cấp ${topCritical.grantedRiskyPermissions.size} quyền nhạy cảm. Nên quét sâu APK hoặc thu hồi quyền."
                )
            )
        }

        if (!vpnRunning || !dohEnabled || !adBlockEnabled) {
            list.add(
                AgentPlaybookItem(
                    priority = "P1",
                    title = "Kích hoạt trọn bộ lá chắn mạng",
                    detail = "Bật VPN Liquid Shield + DoH RFC 8484 + AdBlock + CNAME Unmasking để lọc mã độc và quảng cáo thời gian thực."
                )
            )
        }

        if (feedCount == 0) {
            list.add(
                AgentPlaybookItem(
                    priority = "P1",
                    title = "Đồng bộ Threat & AdBlock Feed",
                    detail = "Tải 200.000+ tên miền mã độc/lừa đảo và quảng cáo (hỗ trợ nén GZIP tốc độ cao)."
                )
            )
        }

        if (list.isEmpty()) {
            list.add(
                AgentPlaybookItem(
                    priority = "P2",
                    title = "Duy trì trạng thái bảo vệ tối ưu",
                    detail = "Định kỳ đo độ trễ DoH khi đổi mạng và quét mọi file APK lạ trước khi cài đặt."
                )
            )
        }
        return list.take(5)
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
        hiddenApps: List<AuditedApp>,
        vpnRunning: Boolean,
        dohEnabled: Boolean,
        adBlockEnabled: Boolean,
        feedCount: Int,
        recentBlocked: List<String>,
        overlappingApkDomains: List<String>,
        targetFile: FileScanResult?
    ): List<String> {
        val list = mutableListOf<String>()

        if (overlappingApkDomains.isNotEmpty()) {
            list.add("Đối chiếu chéo APK <-> DNS: phát hiện lưu lượng DNS trùng khớp với tên miền nhúng trong APK (${overlappingApkDomains.take(3).joinToString(", ")})!")
        }

        if (targetFile != null) {
            val iocText = targetFile.iocFindings.joinToString(" ").lowercase()
            val hasEvasion = iocText.contains("dexclassloader") || iocText.contains("inmemory") ||
                iocText.contains("memfd_create") || targetFile.entropy > 7.65 || targetFile.packerDetected != null
            val hasExfil = iocText.contains("telegram") || iocText.contains("discord") ||
                iocText.contains("webhook") || iocText.contains("ngrok") || iocText.contains("onion")
            if (targetFile.magicMismatch != null) {
                list.add(targetFile.magicMismatch)
            }
            if (targetFile.isDebugCert) {
                list.add("File APK ký bằng khóa Android Debug không chính thức, dễ là bản mod chèn mã độc.")
            }
            if (targetFile.flaggedDomains.isNotEmpty()) {
                list.add("APK nhúng ${targetFile.flaggedDomains.size} tên miền nằm trong danh sách rủi ro/tracker: ${targetFile.flaggedDomains.take(3).joinToString(", ") { it.first }}.")
            }
            targetFile.packerDetected?.let {
                list.add("Phát hiện trình đóng gói mã (Packer): $it che giấu cấu trúc DEX thực.")
            }
            if (hasEvasion && hasExfil) {
                list.add("Chuỗi tấn công dropper: file vừa nén/nạp code động vừa có kênh tuồn dữ liệu ra ngoài (C2/Exfil).")
            }
            if (targetFile.signatureHit != null) {
                list.add("Khớp chữ ký mã độc: ${targetFile.signatureHit}")
            }
        }

        if (criticalApps.isNotEmpty()) {
            val top = criticalApps.first()
            val grantedNote = if (top.grantedRiskyPermissions.isNotEmpty()) ", đã cấp ${top.grantedRiskyPermissions.size} quyền nhạy cảm" else ""
            list.add("App rủi ro cao nhất: ${top.appName} (${top.riskScore}/100${if (top.isSideloaded) ", sideload" else ""}$grantedNote).")
        }
        if (hiddenApps.isNotEmpty()) {
            list.add("Phát hiện ${hiddenApps.size} ứng dụng cài thêm nhưng ẩn biểu tượng launcher: ${hiddenApps.take(2).joinToString(", ") { it.appName }}.")
        }
        if (sideloadApps.size >= 3) {
            list.add("Có ${sideloadApps.size} ứng dụng cài từ nguồn ngoài, làm tăng bề mặt tấn công dropper.")
        }
        if (!vpnRunning) {
            list.add("Tường lửa DNS cục bộ đang tắt, không thể chặn domain C2/phishing/CNAME ẩn theo thời gian thực.")
        } else {
            if (!dohEnabled) {
                list.add("Tường lửa đang chạy UDP cổng 53 không mã hóa. Nên bật DoH để chống nghe lén DNS.")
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
            list.add("Không ghi nhận chuỗi rủi ro chéo nào giữa ứng dụng, file APK và lưu lượng DNS.")
        }
        return list
    }

    private fun buildActions(
        vpnRunning: Boolean,
        dohEnabled: Boolean,
        adBlockEnabled: Boolean,
        feedCount: Int,
        topRiskApp: AuditedApp?,
        hasPostureIssues: Boolean,
        targetFile: FileScanResult?
    ): List<AgentAction> {
        val actions = mutableListOf<AgentAction>()
        if (!vpnRunning || !dohEnabled || !adBlockEnabled || feedCount == 0) {
            actions.add(AgentAction("Gia cố toàn diện 1 chạm", AgentActionType.AUTO_HARDEN_ALL))
        }
        if (!vpnRunning) {
            actions.add(AgentAction("Bật tường lửa VPN", AgentActionType.ENABLE_VPN))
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
        if (targetFile != null && targetFile.flaggedDomains.isNotEmpty()) {
            actions.add(
                AgentAction(
                    label = "Chặn ${targetFile.flaggedDomains.size} domain trong APK",
                    type = AgentActionType.BLOCK_APK_DOMAINS,
                    targetDomains = targetFile.flaggedDomains.map { it.first }
                )
            )
        }
        if (topRiskApp != null) {
            actions.add(AgentAction("Quét sâu APK ${topRiskApp.appName}", AgentActionType.DEEP_SCAN_APP, topRiskApp.packageName))
            actions.add(AgentAction("Thu hồi quyền ${topRiskApp.appName}", AgentActionType.OPEN_APP_SETTINGS, topRiskApp.packageName))
            if (!topRiskApp.isSystem) {
                actions.add(AgentAction("Gỡ ${topRiskApp.appName}", AgentActionType.UNINSTALL_APP, topRiskApp.packageName))
            }
        }
        if (hasPostureIssues) {
            actions.add(AgentAction("Xem 14 chỉ số hệ thống", AgentActionType.OPEN_SYSTEM_TAB))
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
                    append("Tổ hợp Entropy, chứng chỉ, domain nhúng và IOC trùng khớp với mẫu mã độc Android. ")
                }
                topRiskApp != null -> {
                    append("Ưu tiên kiểm tra '${topRiskApp.appName}' (${topRiskApp.riskScore}/100, ${topRiskApp.grantedRiskyPermissions.size} quyền nhạy cảm đang được cấp). ")
                }
                else -> {
                    append("Chưa phát hiện dấu hiệu mã độc rõ ràng trên các ứng dụng người dùng đã cài. ")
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
        hiddenCount: Int,
        vpnRunning: Boolean,
        dohEnabled: Boolean,
        dohStrictMode: Boolean,
        adBlockEnabled: Boolean,
        dohOk: Int,
        dohAvgMs: Long,
        dohFallback: Int,
        dnssecCount: Long,
        cacheHitRate: Int,
        feedCount: Int,
        blockedQueries: Long,
        blockedAds: Long,
        blockedTrackers: Long,
        totalQueries: Long,
        recentBlocked: List<String>,
        overlappingApkDomains: List<String>,
        mitre: List<String>,
        targetFile: FileScanResult?
    ): String {
        val sb = StringBuilder()
        sb.appendLine("Bạn là chuyên gia phân tích mã độc Android cấp cao trong SentinelDroid v12.0.")
        sb.appendLine("Phân tích dữ liệu telemetry ẩn danh dưới đây và trả lời ngắn gọn bằng tiếng Việt có dấu (tối đa 5 câu, không markdown rườm rà, không dấu gạch ngang dài).")
        sb.appendLine("Dòng 1: Kết luận ngắn gọn mức độ rủi ro tổng thể.")
        sb.appendLine("Các dòng sau: Chuỗi rủi ro nguy hiểm nhất (liên kết MITRE ATT&CK v15 nếu có) và 1-2 hành động ưu tiên thực hiện ngay.")
        sb.appendLine()
        sb.appendLine("- Posture 14-layer score: ${posture.score}/100, failed: ${posture.checks.filter { !it.passed }.map { "${it.title}(${it.status})" }}")
        sb.appendLine("- VPN: $vpnRunning, DoH: $dohEnabled (strict=$dohStrictMode, ok=$dohOk, avgMs=$dohAvgMs, fallback=$dohFallback, dnssec=$dnssecCount, cacheHit=$cacheHitRate%), AdBlock: $adBlockEnabled, feeds=$feedCount")
        sb.appendLine("- DNS: blocked=$blockedQueries (ads=$blockedAds, trackers=$blockedTrackers) / total=$totalQueries, recentBlocked=$recentBlocked")
        sb.appendLine("- MITRE Mobile v15: $mitre")
        sb.appendLine("- Apps: sideload=$sideloadCount, hiddenIcon=$hiddenCount, high/critical=${criticalApps.take(5).map { "${it.appName}(${it.riskScore}, granted=${it.grantedRiskyPermissions}, debugCert=${it.isDebugCert}, hidden=${it.isHiddenIcon})" }}")
        if (targetFile != null) {
            sb.appendLine("- Target APK: ${targetFile.fileName}, score=${targetFile.riskScore}/100, framework=${targetFile.detectedFramework}, entropy=${"%.2f".format(targetFile.entropy)}, dex=${targetFile.dexCount}, packer=${targetFile.packerDetected}, debugCert=${targetFile.isDebugCert}, janus=${targetFile.isJanusVulnerable}")
            sb.appendLine("- Flagged embedded domains: ${targetFile.flaggedDomains.take(6)}, DNS overlap: $overlappingApkDomains")
            sb.appendLine("- IOC findings: ${targetFile.iocFindings.take(10)}")
            targetFile.signatureHit?.let { sb.appendLine("- Offline Bloom DB hit: $it") }
            if (targetFile.owaspFindings.isNotEmpty()) sb.appendLine("- OWASP MASTG v2: ${targetFile.owaspFindings.take(6)}")
            targetFile.virusTotalSummary?.let { sb.appendLine("- VirusTotal: $it") }
        }
        return sb.toString()
    }

    private fun normalizeModel(raw: String): String {
        val clean = raw.trim()
        if (clean.isEmpty() || clean == "gemini-3.5-flash-lite") return DEFAULT_MODEL
        return clean
    }

    private fun thinkingBudgetFor(level: String): Int = when (level.lowercase()) {
        "low" -> 512
        "high" -> 4096
        else -> 1536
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
        val useThinking = modelName.contains("2.5")
        val firstTry = callGeminiApi(apiKey, modelName, thinkingLevel, includeThinkingConfig = useThinking, prompt = prompt)
        if (firstTry.text != null) return firstTry

        // Retry without thinkingConfig if model rejected thinkingConfig (HTTP 400)
        if (useThinking && firstTry.errorLabel?.contains("400") == true) {
            val secondTry = callGeminiApi(apiKey, modelName, thinkingLevel, includeThinkingConfig = false, prompt = prompt)
            if (secondTry.text != null) return secondTry
        }

        // Do not cascade on invalid API key (401/403)
        if (firstTry.errorLabel?.contains("401") == true || firstTry.errorLabel?.contains("403") == true) {
            return firstTry
        }

        for (fb in listOf(FALLBACK_MODEL_1, FALLBACK_MODEL_2)) {
            if (fb == modelName) continue
            val fallbackTry = callGeminiApi(apiKey, fb, thinkingLevel, includeThinkingConfig = false, prompt = prompt)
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
                setRequestProperty("User-Agent", "SentinelDroid-Android/12.0")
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
                                JSONObject().put("thinkingBudget", thinkingBudgetFor(thinkingLevel))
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
