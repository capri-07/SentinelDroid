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
    UPDATE_FEEDS,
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
    val actions: List<AgentAction>,
    val steps: List<AgentStep>
)

/**
 * Autonomous multi-step AI Security Agent for SentinelDroid.
 *
 * Works in two modes:
 * 1. Cloud LLM Mode (Gemini API via REST when user configures a local Gemini API key)
 * 2. Offline Heuristic Expert Mode (zero network/key required, deterministic threat correlation)
 */
object SentinelAiAgent {
    private const val CONNECT_TIMEOUT_MS = 10_000
    private const val READ_TIMEOUT_MS = 35_000
    const val DEFAULT_MODEL = "gemini-3.5-flash-lite"
    const val DEFAULT_THINKING_LEVEL = "high"

    private data class GeminiCallResult(
        val text: String?,
        val errorLabel: String? = null
    )

    suspend fun runFullAssessment(
        context: Context,
        apiKey: String,
        modelName: String = DEFAULT_MODEL,
        thinkingLevel: String = DEFAULT_THINKING_LEVEL,
        dohEnabled: Boolean,
        feedDomainCount: Int,
        targetFile: FileScanResult? = null,
        onProgress: (List<AgentStep>) -> Unit
    ): AgentReport {
        val steps = mutableListOf(
            AgentStep("posture", "Kiểm tra tư thế thiết bị", "Đang chờ...", AgentStepState.PENDING),
            AgentStep("apps", "Kiểm toán ứng dụng cài đặt", "Đang chờ...", AgentStepState.PENDING),
            AgentStep("firewall", "Đối chiếu tường lửa, DoH & Cache", "Đang chờ...", AgentStepState.PENDING),
            AgentStep("file", "Phân tích file mục tiêu", "Đang chờ...", AgentStepState.PENDING),
            AgentStep("reason", "AI Agent suy luận & lập phương án", "Đang chờ...", AgentStepState.PENDING)
        )

        fun updateStep(index: Int, detail: String, state: AgentStepState) {
            steps[index] = steps[index].copy(detail = detail, state = state)
            onProgress(steps.toList())
        }

        // Step 1: Device posture
        updateStep(0, "Đang rà Root, ADB, CA lạ, mã hóa...", AgentStepState.RUNNING)
        val posture: PostureReport = DevicePostureChecker.runChecks(context)
        val failedChecks = posture.checks.filter { !it.passed }
        updateStep(
            0,
            if (failedChecks.isEmpty()) "Tất cả kiểm tra đạt (${posture.score}/100)"
            else "${failedChecks.size} cảnh báo tư thế (${posture.score}/100)",
            if (failedChecks.isEmpty()) AgentStepState.DONE else AgentStepState.WARN
        )

        // Step 2: App audit
        updateStep(1, "Đang soi quyền & nguồn cài ứng dụng...", AgentStepState.RUNNING)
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
        updateStep(2, "Đang kiểm tra trạng thái VPN, DoH, Cache & Threat Feed...", AgentStepState.RUNNING)
        val fw = FirewallState.state.value
        val doh = DoHResolver.stats.value
        val cache = DnsCache.stats.value
        val activeFeedCount = maxOf(feedDomainCount, ThreatBlocklist.externalDomainCount())
        val recentBlocked = fw.logs.filter { it.blocked }.take(5).map { it.domain }.distinct()
        updateStep(
            2,
            buildString {
                append(if (fw.isRunning) "VPN bật" else "VPN tắt")
                append(if (dohEnabled) " • DoH (${doh.successCount} OK)" else " • UDP")
                if (cache.hits + cache.misses > 0) {
                    append(" • Cache ${cache.hitRatePercent()}%")
                }
                append(" • $activeFeedCount domain")
            },
            if (fw.isRunning && activeFeedCount > 0) AgentStepState.DONE else AgentStepState.WARN
        )

        // Step 4: Optional target file inspection
        if (targetFile != null) {
            updateStep(
                3,
                "${targetFile.fileName} (${targetFile.riskScore}/100, entropy ${"%.2f".format(targetFile.entropy)})",
                if (targetFile.riskLevel == RiskLevel.CRITICAL || targetFile.riskLevel == RiskLevel.HIGH) {
                    AgentStepState.WARN
                } else {
                    AgentStepState.DONE
                }
            )
        } else {
            updateStep(3, "Không có file APK đang chọn", AgentStepState.DONE)
        }

        // Step 5: Correlation + AI Reasoning
        val offlineCorrelations = buildCorrelations(
            posture = posture,
            criticalApps = criticalApps,
            sideloadApps = sideloadApps,
            vpnRunning = fw.isRunning,
            dohEnabled = dohEnabled,
            feedCount = activeFeedCount,
            recentBlocked = recentBlocked,
            targetFile = targetFile
        )
        val actions = buildActions(
            vpnRunning = fw.isRunning,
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
            updateStep(4, "Đang gửi telemetry ẩn danh cho $modelName...", AgentStepState.RUNNING)
            val prompt = buildTelemetryPrompt(
                posture = posture,
                criticalApps = criticalApps,
                sideloadCount = sideloadApps.size,
                vpnRunning = fw.isRunning,
                dohEnabled = dohEnabled,
                dohOk = doh.successCount,
                dohFallback = doh.fallbackCount,
                cacheHitRate = cache.hitRatePercent(),
                feedCount = activeFeedCount,
                blockedQueries = fw.blockedQueries,
                totalQueries = fw.totalQueries,
                recentBlocked = recentBlocked,
                targetFile = targetFile
            )
            val activeModel = if (modelName == "gemini-2.5-flash") DEFAULT_MODEL else modelName
            val aiCall = callGeminiApi(trimmedKey, activeModel, thinkingLevel, prompt)
            if (aiCall.text != null) {
                Triple(
                    "$activeModel ($thinkingLevel)",
                    extractHeadline(aiCall.text, threatLevel),
                    aiCall.text.trim()
                )
            } else {
                val fallback = buildOfflineSummary(threatLevel, offlineCorrelations, targetFile, criticalApps.firstOrNull())
                val reason = aiCall.errorLabel ?: "API lỗi"
                Triple(
                    "Offline Agent ($reason)",
                    fallback.first,
                    fallback.second
                )
            }
        } else {
            updateStep(4, "Đang suy luận bằng bộ luật cục bộ (Offline)...", AgentStepState.RUNNING)
            val offline = buildOfflineSummary(threatLevel, offlineCorrelations, targetFile, criticalApps.firstOrNull())
            Triple("Offline Expert Agent", offline.first, offline.second)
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
            actions = actions,
            steps = steps.toList()
        )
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
        feedCount: Int,
        recentBlocked: List<String>,
        targetFile: FileScanResult?
    ): List<String> {
        val list = mutableListOf<String>()

        if (targetFile != null) {
            val iocText = targetFile.iocFindings.joinToString(" ").lowercase()
            val hasEvasion = iocText.contains("dexclassloader") || iocText.contains("inmemory") || targetFile.entropy > 7.65
            val hasExfil = iocText.contains("telegram") || iocText.contains("discord") ||
                iocText.contains("webhook") || iocText.contains("ngrok") || iocText.contains("onion.ws")
            val hasMasquerade = targetFile.suspiciousEntries.any {
                it.contains("Ngụy trang") || it.contains("Zip Slip") || it.contains("ZIP Bomb")
            }
            if (hasMasquerade) {
                list.add("Cảnh báo ngụy trang / cấu trúc archive nguy hiểm (double-extension, Zip Slip hoặc ZIP Bomb).")
            }
            if (hasEvasion && hasExfil) {
                list.add("Chuỗi tấn công dropper: file vừa có dấu hiệu nén/nạp code động vừa có kênh tuồn dữ liệu ra ngoài (C2/Exfil).")
            } else if (targetFile.entropy > 7.65) {
                list.add("File mục tiêu có Entropy cao (${"%.2f".format(targetFile.entropy)}/8.00), nghi bị pack hoặc mã hóa payload.")
            }
            if (targetFile.suspiciousEntries.isNotEmpty()) {
                list.add("Phát hiện ${targetFile.suspiciousEntries.size} dấu hiệu payload ẩn/bất thường bên trong archive.")
            }
            if (targetFile.signatureHit != null) {
                list.add("Khớp chữ ký ngoại tuyến: ${targetFile.signatureHit}")
            }
            if (targetFile.owaspFindings.isNotEmpty()) {
                list.add("Ánh xạ OWASP MASTG v2: ${targetFile.owaspFindings.size} điểm yếu tĩnh.")
            }
            if (targetFile.virusTotalSummary != null) {
                list.add("Kết quả VirusTotal: ${targetFile.virusTotalSummary}")
            }
        }

        if (criticalApps.isNotEmpty()) {
            val top = criticalApps.first()
            list.add("App rủi ro cao nhất: ${top.appName} (${top.riskScore}/100${if (top.isSideloaded) ", cài ngoài Play Store" else ""}).")
        }
        if (sideloadApps.size >= 3) {
            list.add("Có ${sideloadApps.size} ứng dụng cài từ nguồn ngoài, làm tăng bề mặt tấn công.")
        }
        if (!vpnRunning) {
            list.add("Tường lửa DNS cục bộ đang tắt, không thể chặn domain C2/phishing/DGA theo thời gian thực.")
        } else if (!dohEnabled) {
            list.add("Tường lửa đang chạy UDP cổng 53 không mã hóa. Nên bật DoH để chống nghe lén/chặn DNS.")
        }
        if (feedCount == 0) {
            list.add("Chưa tải blocklist mã độc trực tuyến (URLhaus, Phishing Army, StevenBlack).")
        }
        if (recentBlocked.isNotEmpty()) {
            list.add("Đã chặn truy vấn tới domain rủi ro: ${recentBlocked.take(3).joinToString(", ")}.")
        }
        val failed = posture.checks.filter { !it.passed }
        if (failed.isNotEmpty()) {
            list.add("Cảnh báo thiết bị: ${failed.take(2).joinToString(", ") { it.title }}.")
        }

        if (list.isEmpty()) {
            list.add("Không ghi nhận chuỗi rủi ro chéo nào giữa ứng dụng, file và lưu lượng mạng.")
        }
        return list
    }

    private fun buildActions(
        vpnRunning: Boolean,
        feedCount: Int,
        topRiskApp: AuditedApp?,
        hasPostureIssues: Boolean
    ): List<AgentAction> {
        val actions = mutableListOf<AgentAction>()
        if (!vpnRunning) {
            actions.add(AgentAction("Bật tường lửa DNS/DoH", AgentActionType.ENABLE_VPN))
        }
        if (feedCount == 0) {
            actions.add(AgentAction("Tải Threat Feed ngay", AgentActionType.UPDATE_FEEDS))
        }
        if (topRiskApp != null) {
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
            RiskLevel.CRITICAL -> "Phát hiện nguy cơ cực cao, cần xử lý ngay"
            RiskLevel.HIGH -> "Phát hiện dấu hiệu bất thường mức cao"
            RiskLevel.MEDIUM -> "Cần siết lại cấu hình bảo vệ"
            RiskLevel.LOW -> "Thiết bị đang ở trạng thái an toàn"
        }
        val body = buildString {
            when {
                targetFile?.riskLevel == RiskLevel.CRITICAL -> {
                    append("Không cài đặt file ${targetFile.fileName} (${targetFile.riskScore}/100). ")
                    append("Tổ hợp chỉ số Entropy, payload ẩn và IOC trùng khớp với mẫu dropper/stealer. ")
                }
                topRiskApp != null -> {
                    append("Ưu tiên kiểm tra quyền hoặc gỡ bỏ ${topRiskApp.appName} (${topRiskApp.riskScore}/100). ")
                }
                else -> {
                    append("Chưa thấy dấu hiệu mã độc rõ ràng trên các ứng dụng đã quét. ")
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
        dohOk: Int,
        dohFallback: Int,
        cacheHitRate: Int,
        feedCount: Int,
        blockedQueries: Long,
        totalQueries: Long,
        recentBlocked: List<String>,
        targetFile: FileScanResult?
    ): String {
        val sb = StringBuilder()
        sb.appendLine("Bạn là chuyên gia phân tích mã độc Android trong ứng dụng SentinelDroid.")
        sb.appendLine("Hãy phân tích dữ liệu telemetry ẩn danh dưới đây và trả lời ngắn gọn bằng tiếng Việt (tối đa 5 câu, không dùng dấu gạch ngang dài, không markdown rườm rà).")
        sb.appendLine("Dòng 1: Kết luận ngắn gọn mức độ rủi ro.")
        sb.appendLine("Các dòng sau: Giải thích chuỗi rủi ro chính (nếu có) và hành động ưu tiên người dùng cần làm ngay.")
        sb.appendLine()
        sb.appendLine("- Posture score: ${posture.score}/100, failed checks: ${posture.checks.filter { !it.passed }.map { it.title }}")
        sb.appendLine("- VPN running: $vpnRunning, DoH enabled: $dohEnabled (ok=$dohOk, fallback=$dohFallback, cacheHitRate=$cacheHitRate%), threat feed domains: $feedCount")
        sb.appendLine("- DNS queries: blocked=$blockedQueries / total=$totalQueries, recent blocked=$recentBlocked")
        sb.appendLine("- Sideloaded apps: $sideloadCount, high/critical apps: ${criticalApps.take(5).map { "${it.appName}(${it.riskScore}, sideload=${it.isSideloaded})" }}")
        if (targetFile != null) {
            sb.appendLine("- Target file: ${targetFile.fileName}, size=${targetFile.fileSizeBytes}, score=${targetFile.riskScore}/100, entropy=${"%.2f".format(targetFile.entropy)}")
            sb.appendLine("- Hidden payloads: ${targetFile.suspiciousEntries}")
            sb.appendLine("- IOC findings: ${targetFile.iocFindings}")
            if (targetFile.signatureHit != null) {
                sb.appendLine("- Offline Signature DB hit: ${targetFile.signatureHit}")
            }
            if (targetFile.owaspFindings.isNotEmpty()) {
                sb.appendLine("- OWASP MASTG v2 findings: ${targetFile.owaspFindings}")
            }
            if (targetFile.virusTotalSummary != null) {
                sb.appendLine("- VirusTotal: ${targetFile.virusTotalSummary}")
            }
        }
        return sb.toString()
    }

    private fun extractHeadline(text: String, level: RiskLevel): String {
        val firstLine = text.lineSequence().map { it.trim() }.firstOrNull { it.isNotEmpty() }
        if (!firstLine.isNullOrBlank() && firstLine.length <= 90) {
            return firstLine.trimStart('#', '*', '-', ' ')
        }
        return when (level) {
            RiskLevel.CRITICAL -> "AI Agent cảnh báo mức nguy hiểm cao"
            RiskLevel.HIGH -> "AI Agent phát hiện dấu hiệu rủi ro"
            RiskLevel.MEDIUM -> "AI Agent đề xuất tăng cường bảo vệ"
            RiskLevel.LOW -> "AI Agent đánh giá thiết bị an toàn"
        }
    }

    /**
     * Parses non-thought response text parts from Gemini REST API response JSON.
     * Skips internal reasoning parts marked with "thought": true.
     */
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

    private fun callGeminiApi(
        apiKey: String,
        modelName: String,
        thinkingLevel: String,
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
                setRequestProperty("User-Agent", "SentinelDroid-Android/10.0")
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
                        // gemini-3.5-flash-lite ignores custom temperature/topK/topP; use thinkingConfig instead
                        put("maxOutputTokens", 2048)
                        put(
                            "thinkingConfig",
                            JSONObject().put("thinkingLevel", thinkingLevel)
                        )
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
                return GeminiCallResult(text = null, errorLabel = errLabel)
            }

            val body = conn.inputStream.bufferedReader(Charsets.UTF_8).use { it.readText() }
            val text = extractResponseText(body)
            if (text != null) {
                GeminiCallResult(text = text)
            } else {
                GeminiCallResult(text = null, errorLabel = "Phản hồi AI rỗng")
            }
        } catch (_: java.net.SocketTimeoutException) {
            GeminiCallResult(text = null, errorLabel = "API timeout")
        } catch (_: Exception) {
            GeminiCallResult(text = null, errorLabel = "Lỗi kết nối AI")
        } finally {
            conn?.disconnect()
        }
    }
}
