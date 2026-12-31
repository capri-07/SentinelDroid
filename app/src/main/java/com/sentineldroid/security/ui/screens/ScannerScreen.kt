package com.sentineldroid.security.ui.screens

import android.widget.Toast
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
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
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import com.sentineldroid.security.ai.AgentAction
import com.sentineldroid.security.ai.AgentReport
import com.sentineldroid.security.ai.AgentStep
import com.sentineldroid.security.ai.AiChatTurn
import com.sentineldroid.security.scanner.FileScanResult
import com.sentineldroid.security.scanner.SignatureDbStats
import com.sentineldroid.security.ui.components.AiAgentPanel
import com.sentineldroid.security.ui.components.EntropyGauge
import com.sentineldroid.security.ui.components.KeyValueMonoRow
import com.sentineldroid.security.ui.components.copyText
import com.sentineldroid.security.ui.theme.LaserScanOverlay
import com.sentineldroid.security.ui.theme.LiquidGlassAccordion
import com.sentineldroid.security.ui.theme.LiquidGlassButton
import com.sentineldroid.security.ui.theme.LiquidGlassCard
import com.sentineldroid.security.ui.theme.LiquidGlassPill
import com.sentineldroid.security.ui.theme.LiquidGlassTonalButton
import com.sentineldroid.security.ui.theme.SentinelColors
import com.sentineldroid.security.ui.theme.SentinelSpacing
import com.sentineldroid.security.ui.theme.liquidGlassSurface
import com.sentineldroid.security.ui.theme.riskColor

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
    var showDbDrawer by rememberSaveable { mutableStateOf(false) }
    var showCertSection by rememberSaveable(result?.sha256) { mutableStateOf(result?.isDebugCert == true) }
    var showDomainSection by rememberSaveable(result?.sha256) { mutableStateOf(result?.flaggedDomains?.isNotEmpty() == true) }
    var showFindingsSection by rememberSaveable(result?.sha256) {
        mutableStateOf(result != null && (result.suspiciousEntries.isNotEmpty() || result.iocFindings.isNotEmpty()))
    }

    LazyColumn(
        contentPadding = PaddingValues(horizontal = 14.dp, vertical = 10.dp),
        verticalArrangement = Arrangement.spacedBy(10.dp)
    ) {
        // Focused Clean APK Picker
        item(key = "scanner_dropzone") {
            Box(
                modifier = Modifier
                    .fillMaxWidth()
                    .liquidGlassSurface(
                        shape = RoundedCornerShape(24.dp),
                        accentTint = SentinelColors.SignalEmerald,
                        topAlpha = 0.22f,
                        bottomAlpha = 0.08f,
                        strongRim = true
                    )
                    .clickable(enabled = !isScanning, onClick = onPickFile)
            ) {
                if (isScanning) {
                    LaserScanOverlay(
                        color = SentinelColors.SignalEmerald,
                        modifier = Modifier.matchParentSize()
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
                        tint = SentinelColors.SignalEmerald,
                        modifier = Modifier.size(32.dp)
                    )
                    Text(
                        text = if (isScanning) "Đang giải phẫu APK..." else "Chọn file APK / Archive để quét",
                        style = MaterialTheme.typography.titleMedium,
                        color = SentinelColors.TextPrimary
                    )
                    Text(
                        text = "$iocRuleCount luật IOC • Chứng chỉ X.509 • OWASP • Bloom DB",
                        style = MaterialTheme.typography.labelMedium,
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
                Text("Cập nhật IOC: $iocRulesUpdated", style = MaterialTheme.typography.labelMedium, fontFamily = FontFamily.Monospace, color = SentinelColors.TextSecondary)
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    LiquidGlassTonalButton(
                        onClick = onUpdateIocRules,
                        enabled = !isUpdatingIoc,
                        accent = SentinelColors.SignalEmerald,
                        modifier = Modifier.weight(1f)
                    ) {
                        if (isUpdatingIoc) {
                            CircularProgressIndicator(modifier = Modifier.size(14.dp), strokeWidth = 2.dp, color = SentinelColors.SignalEmerald)
                        } else {
                            Icon(Icons.Rounded.CloudDownload, contentDescription = null, tint = SentinelColors.SignalEmerald, modifier = Modifier.size(15.dp))
                        }
                        Spacer(Modifier.width(5.dp))
                        Text(if (isUpdatingIoc) "Đang tải" else "Đồng bộ IOC", style = MaterialTheme.typography.labelMedium, color = SentinelColors.TextPrimary)
                    }
                    LiquidGlassTonalButton(
                        onClick = onUpdateBloomDb,
                        enabled = !isUpdatingBloom,
                        accent = SentinelColors.SignalCyan,
                        modifier = Modifier.weight(1f)
                    ) {
                        if (isUpdatingBloom) {
                            CircularProgressIndicator(modifier = Modifier.size(14.dp), strokeWidth = 2.dp, color = SentinelColors.SignalCyan)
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
            item(key = "scanner_loading") {
                Box(Modifier.fillMaxWidth().padding(SentinelSpacing.xl), contentAlignment = Alignment.Center) {
                    CircularProgressIndicator(color = SentinelColors.SignalEmerald)
                }
            }
        } else if (result != null) {
            val color = riskColor(result.riskLevel)

            // Main Verdict Card (concise and instantly readable)
            item(key = "scanner_verdict") {
                LiquidGlassCard(
                    modifier = Modifier.fillMaxWidth(),
                    accentTint = color,
                    strongRim = true
                ) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Column(Modifier.weight(1f)) {
                            Text(result.fileName, style = MaterialTheme.typography.titleMedium, color = SentinelColors.TextPrimary, maxLines = 2, overflow = TextOverflow.Ellipsis)
                            Text(
                                text = "${result.riskLevel.label} • ${result.fileSizeBytes / 1024} KB" +
                                    (result.detectedFramework?.let { " • $it" } ?: ""),
                                style = MaterialTheme.typography.labelMedium,
                                color = color
                            )
                        }
                        Spacer(Modifier.width(8.dp))
                        LiquidGlassPill(text = "${result.riskScore}/100", color = color)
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
                            onClick = { copyText(context, "SHA-256", result.sha256) },
                            accent = SentinelColors.SignalCyan,
                            modifier = Modifier.weight(1f)
                        ) {
                            Icon(Icons.Rounded.ContentCopy, contentDescription = null, tint = SentinelColors.SignalCyan, modifier = Modifier.size(15.dp))
                            Spacer(Modifier.width(5.dp))
                            Text("Copy SHA", style = MaterialTheme.typography.labelMedium, color = SentinelColors.TextPrimary)
                        }
                        LiquidGlassButton(
                            onClick = onCheckVt,
                            enabled = !isCheckingVt,
                            accent = SentinelColors.SignalEmerald,
                            modifier = Modifier.weight(1f)
                        ) {
                            if (isCheckingVt) {
                                CircularProgressIndicator(modifier = Modifier.size(14.dp), strokeWidth = 2.dp, color = SentinelColors.OnSignalEmerald)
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

            // Collapsible IOC & OWASP Findings (auto-opened if warnings exist)
            if (result.suspiciousEntries.isNotEmpty() || result.iocFindings.isNotEmpty() || result.owaspFindings.isNotEmpty()) {
                item(key = "scanner_findings") {
                    val totalFindings = result.suspiciousEntries.size + result.iocFindings.size + result.owaspFindings.size
                    LiquidGlassAccordion(
                        title = "Dấu hiệu IOC & OWASP",
                        subtitle = "${result.suspiciousEntries.size} bất thường • ${result.iocFindings.size} IOC • ${result.owaspFindings.size} OWASP",
                        expanded = showFindingsSection,
                        onToggle = { showFindingsSection = !showFindingsSection },
                        accentTint = if (result.suspiciousEntries.isNotEmpty()) SentinelColors.SignalRed else SentinelColors.SignalAmber,
                        badgeText = "$totalFindings"
                    ) {
                        result.suspiciousEntries.forEach { Text("• $it", style = MaterialTheme.typography.labelMedium, color = SentinelColors.SignalRed) }
                        if (result.suspiciousEntries.isNotEmpty() && result.iocFindings.isNotEmpty()) HorizontalDivider(color = SentinelColors.GlassRimSoft)
                        result.iocFindings.forEach { Text("• $it", style = MaterialTheme.typography.labelMedium, color = SentinelColors.TextPrimary) }
                        if (result.owaspFindings.isNotEmpty()) {
                            HorizontalDivider(color = SentinelColors.GlassRimSoft)
                            result.owaspFindings.forEach { Text("• $it", style = MaterialTheme.typography.labelMedium, color = SentinelColors.SignalCyan) }
                        }
                    }
                }
            }

            // Collapsible Embedded Domains + 1-tap Block to VPN
            if (result.extractedDomains.isNotEmpty()) {
                item(key = "scanner_domains") {
                    LiquidGlassAccordion(
                        title = "Tên miền nhúng trong APK",
                        subtitle = if (result.flaggedDomains.isNotEmpty()) "${result.flaggedDomains.size} tên miền bị gắn cờ rủi ro" else "${result.extractedDomains.size} tên miền tìm thấy",
                        expanded = showDomainSection,
                        onToggle = { showDomainSection = !showDomainSection },
                        accentTint = if (result.flaggedDomains.isNotEmpty()) SentinelColors.SignalRed else SentinelColors.SignalCyan,
                        badgeText = "${result.extractedDomains.size}"
                    ) {
                        if (result.flaggedDomains.isNotEmpty()) {
                            result.flaggedDomains.forEach { (dom, reason) ->
                                Text("• $dom ($reason)", style = MaterialTheme.typography.labelMedium, fontFamily = FontFamily.Monospace, color = SentinelColors.SignalRed)
                            }
                            LiquidGlassButton(
                                onClick = {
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
                        val cleanDomains = result.extractedDomains.filter { dom -> result.flaggedDomains.none { it.first == dom } }
                        if (cleanDomains.isNotEmpty()) {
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

            // Collapsible Certificate X.509, Hashes & Manifest
            item(key = "scanner_cert") {
                LiquidGlassAccordion(
                    title = "Chứng chỉ X.509, Hash & Manifest",
                    subtitle = result.packageName ?: "${result.dexCount} DEX • ${result.nativeLibs.size} thư viện .so",
                    expanded = showCertSection,
                    onToggle = { showCertSection = !showCertSection },
                    accentTint = if (result.isDebugCert) SentinelColors.SignalRed else SentinelColors.SignalBlue
                ) {
                    result.packageName?.let { KeyValueMonoRow("Package", "$it (v${result.versionName ?: "N/A"})") }
                    result.certSubject?.let { KeyValueMonoRow("Chứng chỉ X.509", it) }
                    KeyValueMonoRow("SHA-256", result.sha256)
                    KeyValueMonoRow("MD5", result.md5)
                    if (result.manifestFlags.isNotEmpty()) {
                        HorizontalDivider(color = SentinelColors.GlassRimSoft)
                        result.manifestFlags.forEach { flag ->
                            val c = if (flag.startsWith("Cảnh báo") || flag.startsWith("Rủi ro")) SentinelColors.SignalAmber else SentinelColors.TextSecondary
                            Text("• $flag", style = MaterialTheme.typography.labelMedium, color = c)
                        }
                    }
                    if (result.nativeLibs.isNotEmpty()) {
                        Text(
                            text = "Native (${result.nativeLibs.size}): ${result.nativeLibs.take(10).joinToString(", ")}",
                            style = MaterialTheme.typography.labelMedium,
                            fontFamily = FontFamily.Monospace,
                            color = SentinelColors.TextSecondary
                        )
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
