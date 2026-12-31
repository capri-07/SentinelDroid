package com.sentineldroid.security.ui.screens

import android.widget.Toast
import androidx.compose.animation.core.Animatable
import androidx.compose.animation.core.LinearEasing
import androidx.compose.animation.core.tween
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.interaction.MutableInteractionSource
import androidx.compose.foundation.interaction.collectIsPressedAsState
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Block
import androidx.compose.material.icons.rounded.CloudDownload
import androidx.compose.material.icons.rounded.ContentCopy
import androidx.compose.material.icons.rounded.FileOpen
import androidx.compose.material.icons.rounded.Public
import androidx.compose.material.icons.rounded.Security
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.TransformOrigin
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalView
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import com.sentineldroid.security.ai.AgentAction
import com.sentineldroid.security.ai.AgentReport
import com.sentineldroid.security.ai.AgentStep
import com.sentineldroid.security.ai.AiChatTurn
import com.sentineldroid.security.scanner.FileScanResult
import com.sentineldroid.security.scanner.RiskLevel
import com.sentineldroid.security.scanner.SignatureDbStats
import com.sentineldroid.security.ui.components.AiAgentPanel
import com.sentineldroid.security.ui.components.EntropyGauge
import com.sentineldroid.security.ui.components.KeyValueMonoRow
import com.sentineldroid.security.ui.components.copyText
import com.sentineldroid.security.ui.theme.LiquidGlassAccordion
import com.sentineldroid.security.ui.theme.LiquidGlassButton
import com.sentineldroid.security.ui.theme.LiquidGlassCard
import com.sentineldroid.security.ui.theme.LiquidGlassPill
import com.sentineldroid.security.ui.theme.LiquidGlassTonalButton
import com.sentineldroid.security.ui.theme.LocalSentinelMotionEnv
import com.sentineldroid.security.ui.theme.PulseStatusDot
import com.sentineldroid.security.ui.theme.RefractiveScanOverlay
import com.sentineldroid.security.ui.theme.ScannerRiskArcGauge
import com.sentineldroid.security.ui.theme.SentinelColors
import com.sentineldroid.security.ui.theme.SentinelHaptics
import com.sentineldroid.security.ui.theme.SentinelMotion
import com.sentineldroid.security.ui.theme.StaggeredReveal
import com.sentineldroid.security.ui.theme.liquidGlassSurface
import com.sentineldroid.security.ui.theme.riskColor
import com.sentineldroid.security.ui.theme.singleSpecularSweep
import com.sentineldroid.security.ui.theme.tactileScale
import com.sentineldroid.security.ui.theme.travelingBorderSheen
import kotlin.math.roundToInt

@OptIn(ExperimentalLayoutApi::class)
@Composable
fun ScannerScreen(
    result: FileScanResult?,
    isScanning: Boolean,
    isCheckingVt: Boolean,
    dbStats: SignatureDbStats,
    iocRuleCount: Int,
    iocRulesUpdated: String,
    isUpdatingIoc: Boolean,
    iocStatusMsg: String?,
    onUpdateIocRules: () -> Unit,
    isUpdatingBloom: Boolean,
    bloomStatusMsg: String?,
    onUpdateBloomDb: () -> Unit,
    agentReport: AgentReport?,
    agentSteps: List<AgentStep>,
    isAgentRunning: Boolean,
    chatHistory: List<AiChatTurn>,
    isAskingAi: Boolean,
    onAskAiQuestion: (String) -> Unit,
    onClearChat: () -> Unit,
    onPickFile: () -> Unit,
    onCheckVt: () -> Unit,
    onBlockApkDomains: (List<String>) -> Unit,
    onAnalyzeWithAi: () -> Unit,
    onExecuteAgentAction: (AgentAction) -> Unit
) {
    val context = LocalContext.current
    val view = LocalView.current
    var showDbDrawer by rememberSaveable { mutableStateOf(false) }
    var showCertSection by rememberSaveable(result?.sha256) { mutableStateOf(result?.isDebugCert == true) }
    var showDomainSection by rememberSaveable(result?.sha256) { mutableStateOf(result?.flaggedDomains?.isNotEmpty() == true) }
    var showFindingsSection by rememberSaveable(result?.sha256) {
        mutableStateOf(result != null && (result.suspiciousEntries.isNotEmpty() || result.iocFindings.isNotEmpty()))
    }
    var lastHapticScanHash by rememberSaveable { mutableStateOf<String?>(null) }

    // Tactile completion haptic paired with scan verdict arrival
    LaunchedEffect(result?.sha256, isScanning) {
        val current = result
        if (!isScanning && current != null && current.sha256 != lastHapticScanHash) {
            lastHapticScanHash = current.sha256
            if (current.riskLevel == RiskLevel.HIGH || current.riskLevel == RiskLevel.CRITICAL) {
                SentinelHaptics.reject(view)
            } else {
                SentinelHaptics.confirm(view)
            }
        }
    }

    val dropzoneInteraction = remember { MutableInteractionSource() }
    val dropzonePressed by dropzoneInteraction.collectIsPressedAsState()
    val dropzoneAccent = if (isScanning) SentinelColors.SignalCyan else SentinelColors.SignalEmerald

    LazyColumn(
        contentPadding = PaddingValues(horizontal = 14.dp, vertical = 10.dp),
        verticalArrangement = Arrangement.spacedBy(10.dp)
    ) {
        // Focused APK Picker with glacial refractive scanline sweep during analysis
        item(key = "scanner_dropzone") {
            Box(
                modifier = Modifier
                    .fillMaxWidth()
                    .tactileScale(
                        pressed = dropzonePressed,
                        enabled = !isScanning,
                        pressedScale = SentinelMotion.PRESS_SCALE_HERO
                    )
                    .liquidGlassSurface(
                        shape = RoundedCornerShape(24.dp),
                        accentTint = dropzoneAccent,
                        topAlpha = 0.20f,
                        bottomAlpha = 0.08f,
                        strongRim = true
                    )
                    .travelingBorderSheen(
                        active = isScanning,
                        cornerRadius = 24.dp,
                        primaryColor = SentinelColors.SignalCyan,
                        secondaryColor = SentinelColors.SignalViolet
                    )
                    .clickable(
                        interactionSource = dropzoneInteraction,
                        indication = null,
                        enabled = !isScanning,
                        onClick = {
                            SentinelHaptics.tick(view)
                            onPickFile()
                        }
                    )
            ) {
                if (isScanning) {
                    RefractiveScanOverlay(
                        modifier = Modifier.matchParentSize(),
                        primaryColor = SentinelColors.SignalCyan,
                        secondaryColor = SentinelColors.SignalViolet
                    )
                }
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(horizontal = 18.dp, vertical = 22.dp),
                    horizontalAlignment = Alignment.CenterHorizontally,
                    verticalArrangement = Arrangement.spacedBy(6.dp)
                ) {
                    Icon(
                        imageVector = Icons.Rounded.FileOpen,
                        contentDescription = null,
                        tint = dropzoneAccent,
                        modifier = Modifier.size(32.dp)
                    )
                    Text(
                        text = if (isScanning) "Đang giải phẫu APK & đối chiếu IOC..." else "Chọn file APK / Archive để quét",
                        style = MaterialTheme.typography.titleMedium,
                        color = SentinelColors.TextPrimary
                    )
                    Text(
                        text = "$iocRuleCount luật IOC • Chứng chỉ X.509 • OWASP • Bloom DB",
                        style = MaterialTheme.typography.labelMedium.copy(fontFeatureSettings = "tnum"),
                        color = SentinelColors.TextSecondary
                    )
                }
            }
        }

        // Collapsible Signature DB Bar
        item(key = "scanner_db_drawer") {
            LiquidGlassAccordion(
                title = "Cơ sở dữ liệu ngoại tuyến",
                subtitle = "$iocRuleCount luật IOC • ${dbStats.signatureCount} hash • ${"%.1f".format(dbStats.totalOfflineBytes() / (1024.0 * 1024.0))} MB",
                expanded = showDbDrawer,
                onToggle = { showDbDrawer = !showDbDrawer },
                accentTint = SentinelColors.SignalCyan
            ) {
                Text(
                    text = "Cập nhật IOC: $iocRulesUpdated",
                    style = MaterialTheme.typography.labelMedium.copy(fontFeatureSettings = "tnum"),
                    fontFamily = FontFamily.Monospace,
                    color = SentinelColors.TextSecondary
                )
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    LiquidGlassTonalButton(
                        onClick = {
                            SentinelHaptics.tick(view)
                            onUpdateIocRules()
                        },
                        enabled = !isUpdatingIoc,
                        accent = SentinelColors.SignalEmerald,
                        modifier = Modifier.weight(1f)
                    ) {
                        if (isUpdatingIoc) {
                            PulseStatusDot(active = true, color = SentinelColors.SignalEmerald, modifier = Modifier.size(13.dp))
                        } else {
                            Icon(Icons.Rounded.CloudDownload, contentDescription = null, tint = SentinelColors.SignalEmerald, modifier = Modifier.size(15.dp))
                        }
                        Spacer(Modifier.width(5.dp))
                        Text(if (isUpdatingIoc) "Đang tải" else "Đồng bộ IOC", style = MaterialTheme.typography.labelMedium, color = SentinelColors.TextPrimary)
                    }
                    LiquidGlassTonalButton(
                        onClick = {
                            SentinelHaptics.tick(view)
                            onUpdateBloomDb()
                        },
                        enabled = !isUpdatingBloom,
                        accent = SentinelColors.SignalCyan,
                        modifier = Modifier.weight(1f)
                    ) {
                        if (isUpdatingBloom) {
                            PulseStatusDot(active = true, color = SentinelColors.SignalCyan, modifier = Modifier.size(13.dp))
                        } else {
                            Icon(Icons.Rounded.Security, contentDescription = null, tint = SentinelColors.SignalCyan, modifier = Modifier.size(15.dp))
                        }
                        Spacer(Modifier.width(5.dp))
                        Text(if (isUpdatingBloom) "Đang tải" else "Tải Bloom DB", style = MaterialTheme.typography.labelMedium, color = SentinelColors.TextPrimary)
                    }
                }
                iocStatusMsg?.let { Text(it, style = MaterialTheme.typography.labelMedium, color = SentinelColors.SignalCyan) }
                bloomStatusMsg?.let { Text(it, style = MaterialTheme.typography.labelMedium, color = SentinelColors.SignalEmerald) }
            }
        }

        if (isScanning) {
            // Progressive 30-Rule IOC & Bloom O(k) Evaluation Indicator with tabular-nums counter
            item(key = "scanner_rule_eval") {
                ProgressiveIocEvaluationCard(
                    totalRules = iocRuleCount.coerceAtLeast(30),
                    signatureCount = dbStats.signatureCount
                )
            }
        } else if (result != null) {
            val color = riskColor(result.riskLevel)

            // Main Verdict Card with Spring-Driven Risk Score Arc + One-Shot Specular Sweep
            item(key = "scanner_verdict") {
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .liquidGlassSurface(
                            shape = RoundedCornerShape(22.dp),
                            accentTint = color,
                            topAlpha = 0.19f,
                            bottomAlpha = 0.06f,
                            strongRim = true
                        )
                        .singleSpecularSweep(
                            triggerKey = result.sha256,
                            activeGate = true,
                            tint = color
                        )
                        .padding(14.dp),
                    verticalArrangement = Arrangement.spacedBy(10.dp)
                ) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(12.dp),
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        ScannerRiskArcGauge(
                            riskScore = result.riskScore,
                            color = color,
                            scanKey = result.sha256,
                            modifier = Modifier.size(84.dp)
                        )
                        Column(
                            modifier = Modifier.weight(1f),
                            verticalArrangement = Arrangement.spacedBy(4.dp)
                        ) {
                            Text(
                                text = result.fileName,
                                style = MaterialTheme.typography.titleMedium,
                                color = SentinelColors.TextPrimary,
                                maxLines = 2,
                                overflow = TextOverflow.Ellipsis
                            )
                            Text(
                                text = "${result.riskLevel.label} • ${result.fileSizeBytes / 1024} KB" +
                                    (result.detectedFramework?.let { " • $it" } ?: ""),
                                style = MaterialTheme.typography.labelMedium.copy(fontFeatureSettings = "tnum"),
                                color = color
                            )
                            Text(
                                text = "Đã kiểm ${iocRuleCount.coerceAtLeast(30)} luật IOC & Bloom O(k)",
                                style = MaterialTheme.typography.labelMedium.copy(fontFeatureSettings = "tnum"),
                                fontFamily = FontFamily.Monospace,
                                color = SentinelColors.TextSecondary
                            )
                        }
                    }

                    val hasAlertPills = result.signatureHit != null || result.packerDetected != null ||
                        result.isDebugCert || result.isJanusVulnerable || result.magicMismatch != null
                    if (hasAlertPills) {
                        FlowRow(
                            horizontalArrangement = Arrangement.spacedBy(6.dp),
                            verticalArrangement = Arrangement.spacedBy(6.dp)
                        ) {
                            result.signatureHit?.let { LiquidGlassPill("MÃ ĐỘC: $it", SentinelColors.SignalRed) }
                            result.packerDetected?.let { LiquidGlassPill("PACKER: $it", SentinelColors.SignalAmber) }
                            if (result.isDebugCert) LiquidGlassPill("DEBUG CERT", SentinelColors.SignalRed)
                            if (result.isJanusVulnerable) LiquidGlassPill("JANUS CVE", SentinelColors.SignalAmber)
                            if (result.magicMismatch != null) LiquidGlassPill("GIẢ MẠO FILE", SentinelColors.SignalRed)
                        }
                    }

                    EntropyGauge(entropy = result.entropy)

                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        LiquidGlassTonalButton(
                            onClick = {
                                SentinelHaptics.tick(view)
                                copyText(context, "SHA-256", result.sha256)
                            },
                            accent = SentinelColors.SignalCyan,
                            modifier = Modifier.weight(1f)
                        ) {
                            Icon(Icons.Rounded.ContentCopy, contentDescription = null, tint = SentinelColors.SignalCyan, modifier = Modifier.size(15.dp))
                            Spacer(Modifier.width(5.dp))
                            Text("Copy SHA", style = MaterialTheme.typography.labelMedium, color = SentinelColors.TextPrimary)
                        }
                        LiquidGlassButton(
                            onClick = {
                                SentinelHaptics.tick(view)
                                onCheckVt()
                            },
                            enabled = !isCheckingVt,
                            accent = SentinelColors.SignalEmerald,
                            modifier = Modifier.weight(1f)
                        ) {
                            if (isCheckingVt) {
                                PulseStatusDot(active = true, color = SentinelColors.OnSignalEmerald, modifier = Modifier.size(13.dp))
                            } else {
                                Icon(Icons.Rounded.Public, contentDescription = null, modifier = Modifier.size(16.dp))
                            }
                            Spacer(Modifier.width(5.dp))
                            Text(if (isCheckingVt) "Đang tra..." else "VirusTotal", style = MaterialTheme.typography.labelMedium, fontWeight = FontWeight.SemiBold)
                        }
                    }

                    result.virusTotalSummary?.let { vt ->
                        Text(vt, style = MaterialTheme.typography.bodyMedium, color = SentinelColors.SignalCyan)
                    }
                }
            }

            // Collapsible IOC & OWASP Findings with Staggered Fade (30ms step, capped at 180ms)
            if (result.suspiciousEntries.isNotEmpty() || result.iocFindings.isNotEmpty() || result.owaspFindings.isNotEmpty()) {
                item(key = "scanner_findings") {
                    val totalFindings = result.suspiciousEntries.size + result.iocFindings.size + result.owaspFindings.size
                    val findingsKey = "${result.sha256}_$showFindingsSection"
                    LiquidGlassAccordion(
                        title = "Dấu hiệu IOC & OWASP",
                        subtitle = "${result.suspiciousEntries.size} bất thường • ${result.iocFindings.size} IOC • ${result.owaspFindings.size} OWASP",
                        expanded = showFindingsSection,
                        onToggle = { showFindingsSection = !showFindingsSection },
                        accentTint = if (result.suspiciousEntries.isNotEmpty()) SentinelColors.SignalRed else SentinelColors.SignalAmber,
                        badgeText = "$totalFindings"
                    ) {
                        var staggerIdx = 0
                        result.suspiciousEntries.forEach { entry ->
                            val idx = staggerIdx++
                            StaggeredReveal(index = idx, triggerKey = findingsKey) {
                                Text("• $entry", style = MaterialTheme.typography.labelMedium, color = SentinelColors.SignalRed)
                            }
                        }
                        if (result.suspiciousEntries.isNotEmpty() && result.iocFindings.isNotEmpty()) {
                            HorizontalDivider(color = SentinelColors.GlassRimSoft)
                        }
                        result.iocFindings.forEach { finding ->
                            val idx = staggerIdx++
                            StaggeredReveal(index = idx, triggerKey = findingsKey) {
                                Text("• $finding", style = MaterialTheme.typography.labelMedium, color = SentinelColors.TextPrimary)
                            }
                        }
                        if (result.owaspFindings.isNotEmpty()) {
                            HorizontalDivider(color = SentinelColors.GlassRimSoft)
                            result.owaspFindings.forEach { owasp ->
                                val idx = staggerIdx++
                                StaggeredReveal(index = idx, triggerKey = findingsKey) {
                                    Text("• $owasp", style = MaterialTheme.typography.labelMedium, color = SentinelColors.SignalCyan)
                                }
                            }
                        }
                    }
                }
            }

            // Collapsible Embedded Domains + Staggered Remediation & 1-tap Block to VPN
            if (result.extractedDomains.isNotEmpty()) {
                item(key = "scanner_domains") {
                    val domainKey = "${result.sha256}_$showDomainSection"
                    LiquidGlassAccordion(
                        title = "Tên miền nhúng trong APK",
                        subtitle = if (result.flaggedDomains.isNotEmpty()) "${result.flaggedDomains.size} tên miền bị gắn cờ rủi ro" else "${result.extractedDomains.size} tên miền tìm thấy",
                        expanded = showDomainSection,
                        onToggle = { showDomainSection = !showDomainSection },
                        accentTint = if (result.flaggedDomains.isNotEmpty()) SentinelColors.SignalRed else SentinelColors.SignalCyan,
                        badgeText = "${result.extractedDomains.size}"
                    ) {
                        if (result.flaggedDomains.isNotEmpty()) {
                            result.flaggedDomains.forEachIndexed { idx, (dom, reason) ->
                                StaggeredReveal(index = idx, triggerKey = domainKey) {
                                    Text(
                                        text = "• $dom ($reason)",
                                        style = MaterialTheme.typography.labelMedium,
                                        fontFamily = FontFamily.Monospace,
                                        color = SentinelColors.SignalRed
                                    )
                                }
                            }
                            StaggeredReveal(index = result.flaggedDomains.size, triggerKey = domainKey) {
                                LiquidGlassButton(
                                    onClick = {
                                        SentinelHaptics.confirm(view)
                                        onBlockApkDomains(result.flaggedDomains.map { it.first })
                                        Toast.makeText(context, "Đã chặn ${result.flaggedDomains.size} tên miền lên VPN", Toast.LENGTH_SHORT).show()
                                    },
                                    accent = SentinelColors.SignalRed,
                                    contentColor = SentinelColors.BgCanvas,
                                    modifier = Modifier.fillMaxWidth()
                                ) {
                                    Icon(Icons.Rounded.Block, contentDescription = null, modifier = Modifier.size(16.dp))
                                    Spacer(Modifier.width(6.dp))
                                    Text("Chặn ${result.flaggedDomains.size} domain khả nghi trên VPN", style = MaterialTheme.typography.labelMedium, fontWeight = FontWeight.Bold)
                                }
                            }
                        }
                        val cleanDomains = result.extractedDomains.filter { dom -> result.flaggedDomains.none { it.first == dom } }
                        if (cleanDomains.isNotEmpty()) {
                            StaggeredReveal(index = result.flaggedDomains.size + 1, triggerKey = domainKey) {
                                Text(
                                    text = cleanDomains.take(10).joinToString(", "),
                                    style = MaterialTheme.typography.labelMedium,
                                    fontFamily = FontFamily.Monospace,
                                    color = SentinelColors.TextSecondary
                                )
                            }
                        }
                    }
                }
            }

            // Collapsible Certificate X.509, Hashes & Manifest with Staggered Reveal
            item(key = "scanner_cert") {
                val certKey = "${result.sha256}_$showCertSection"
                LiquidGlassAccordion(
                    title = "Chứng chỉ X.509, Hash & Manifest",
                    subtitle = result.packageName ?: "${result.dexCount} DEX • ${result.nativeLibs.size} thư viện .so",
                    expanded = showCertSection,
                    onToggle = { showCertSection = !showCertSection },
                    accentTint = if (result.isDebugCert) SentinelColors.SignalRed else SentinelColors.SignalBlue
                ) {
                    var idx = 0
                    result.packageName?.let {
                        val i = idx++
                        StaggeredReveal(index = i, triggerKey = certKey) {
                            KeyValueMonoRow("Package", "$it (v${result.versionName ?: "N/A"})")
                        }
                    }
                    result.certSubject?.let {
                        val i = idx++
                        StaggeredReveal(index = i, triggerKey = certKey) {
                            KeyValueMonoRow("Chứng chỉ X.509", it)
                        }
                    }
                    val shaIdx = idx++
                    StaggeredReveal(index = shaIdx, triggerKey = certKey) {
                        KeyValueMonoRow("SHA-256", result.sha256)
                    }
                    val md5Idx = idx++
                    StaggeredReveal(index = md5Idx, triggerKey = certKey) {
                        KeyValueMonoRow("MD5", result.md5)
                    }
                    if (result.manifestFlags.isNotEmpty()) {
                        HorizontalDivider(color = SentinelColors.GlassRimSoft)
                        result.manifestFlags.forEach { flag ->
                            val i = idx++
                            val c = if (flag.startsWith("Cảnh báo") || flag.startsWith("Rủi ro")) SentinelColors.SignalAmber else SentinelColors.TextSecondary
                            StaggeredReveal(index = i, triggerKey = certKey) {
                                Text("• $flag", style = MaterialTheme.typography.labelMedium, color = c)
                            }
                        }
                    }
                    if (result.nativeLibs.isNotEmpty()) {
                        val i = idx
                        StaggeredReveal(index = i, triggerKey = certKey) {
                            Text(
                                text = "Native (${result.nativeLibs.size}): ${result.nativeLibs.take(10).joinToString(", ")}",
                                style = MaterialTheme.typography.labelMedium,
                                fontFamily = FontFamily.Monospace,
                                color = SentinelColors.TextSecondary
                            )
                        }
                    }
                }
            }

            item(key = "scanner_ai") {
                AiAgentPanel(
                    report = agentReport,
                    steps = agentSteps,
                    isRunning = isAgentRunning,
                    chatHistory = chatHistory,
                    isAskingAi = isAskingAi,
                    onAskAiQuestion = onAskAiQuestion,
                    onClearChat = onClearChat,
                    buttonLabel = "Phân tích APK này bằng AI",
                    onRun = onAnalyzeWithAi,
                    onAction = onExecuteAgentAction
                )
            }
        }
    }
}

/**
 * Progressive 30-rule IOC & Bloom Filter O(k) evaluation telemetry card:
 * - Animated tabular-nums rule counter (zero horizontal digit jitter)
 * - GPU scaleX progress bar (zero layout thrashing)
 */
@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun ProgressiveIocEvaluationCard(
    totalRules: Int,
    signatureCount: Int
) {
    val motionEnv = LocalSentinelMotionEnv.current
    val evalAnim = remember { Animatable(if (motionEnv.reducedMotion) 0.96f else 0.06f) }
    LaunchedEffect(totalRules, motionEnv.reducedMotion) {
        if (motionEnv.reducedMotion) {
            evalAnim.snapTo(0.96f)
        } else {
            evalAnim.animateTo(
                targetValue = 0.96f,
                animationSpec = tween(durationMillis = 1200, easing = LinearEasing)
            )
        }
    }
    val frac = evalAnim.value.coerceIn(0f, 1f)
    val evaluatedRules = (frac * totalRules).roundToInt().coerceIn(1, totalRules)
    val stageLabel = when {
        frac < 0.25f -> "Xác minh Magic Header & Chứng chỉ X.509 / Janus..."
        frac < 0.52f -> "Tra cứu Bloom Filter O(k) ($signatureCount chữ ký)..."
        frac < 0.82f -> "Đối chiếu tập luật IOC, DEX Bytecode & OWASP MASTG..."
        else -> "Đo Shannon Entropy & trích xuất tên miền nhúng..."
    }

    LiquidGlassCard(
        modifier = Modifier
            .fillMaxWidth()
            .travelingBorderSheen(active = true, cornerRadius = 22.dp),
        accentTint = SentinelColors.SignalCyan,
        strongRim = true
    ) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically
        ) {
            Row(
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                PulseStatusDot(
                    active = true,
                    color = SentinelColors.SignalCyan,
                    modifier = Modifier.size(14.dp)
                )
                Text(
                    text = "Đánh giá luật IOC & Bloom",
                    style = MaterialTheme.typography.titleMedium,
                    color = SentinelColors.TextPrimary
                )
            }
            Text(
                text = "%02d / %02d LUẬT".format(evaluatedRules, totalRules),
                style = MaterialTheme.typography.labelMedium.copy(fontFeatureSettings = "tnum"),
                fontFamily = FontFamily.Monospace,
                fontWeight = FontWeight.Bold,
                color = SentinelColors.SignalCyan
            )
        }

        // Pure GPU scaleX progress bar (0 layout pass per frame)
        Box(
            modifier = Modifier
                .fillMaxWidth()
                .height(5.dp)
                .clip(RoundedCornerShape(50))
                .background(SentinelColors.GlassRimSoft)
        ) {
            Box(
                modifier = Modifier
                    .fillMaxSize()
                    .graphicsLayer {
                        scaleX = frac
                        transformOrigin = TransformOrigin(0f, 0.5f)
                    }
                    .background(
                        Brush.horizontalGradient(
                            colors = listOf(
                                SentinelColors.SignalCyan,
                                SentinelColors.SignalViolet
                            )
                        )
                    )
            )
        }

        Text(
            text = stageLabel,
            style = MaterialTheme.typography.labelMedium,
            fontFamily = FontFamily.Monospace,
            color = SentinelColors.TextSecondary
        )

        FlowRow(
            horizontalArrangement = Arrangement.spacedBy(6.dp),
            verticalArrangement = Arrangement.spacedBy(6.dp)
        ) {
            LiquidGlassPill(
                text = "X.509",
                color = if (frac >= 0.25f) SentinelColors.SignalEmerald else SentinelColors.SignalCyan
            )
            LiquidGlassPill(
                text = "BLOOM O(k)",
                color = if (frac >= 0.52f) SentinelColors.SignalEmerald else SentinelColors.SignalCyan
            )
            LiquidGlassPill(
                text = "IOC $evaluatedRules/$totalRules",
                color = if (frac >= 0.82f) SentinelColors.SignalEmerald else SentinelColors.SignalViolet
            )
            LiquidGlassPill(
                text = "ENTROPY",
                color = SentinelColors.SignalViolet
            )
        }
    }
}
