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
import androidx.compose.material.icons.rounded.VerifiedUser
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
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

    LazyColumn(
        contentPadding = PaddingValues(horizontal = SentinelSpacing.lg, vertical = SentinelSpacing.md),
        verticalArrangement = Arrangement.spacedBy(SentinelSpacing.md)
    ) {
        item(key = "scanner_dropzone") {
            LiquidGlassCard(
                modifier = Modifier.fillMaxWidth(),
                accentTint = SentinelColors.SignalEmerald,
                strongRim = true
            ) {
                Text("Phân tích tĩnh APK & Archive", style = MaterialTheme.typography.titleLarge, color = SentinelColors.TextPrimary)
                Text(
                    text = "Giải phẫu DEX/SO, chứng chỉ X.509, Magic Header, Packer, trích xuất tên miền C2, $iocRuleCount luật IOC, OWASP MASTG v2 & Bloom O(k).",
                    style = MaterialTheme.typography.bodyMedium,
                    color = SentinelColors.TextSecondary
                )

                Box(
                    modifier = Modifier
                        .fillMaxWidth()
                        .liquidGlassSurface(
                            shape = RoundedCornerShape(22.dp),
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
                            .padding(SentinelSpacing.xl),
                        horizontalAlignment = Alignment.CenterHorizontally,
                        verticalArrangement = Arrangement.spacedBy(SentinelSpacing.sm)
                    ) {
                        Icon(
                            imageVector = Icons.Rounded.FileOpen,
                            contentDescription = null,
                            tint = SentinelColors.SignalEmerald,
                            modifier = Modifier.size(32.dp)
                        )
                        Text(
                            text = if (isScanning) "Đang quét laser & giải phẫu nhị phân..." else "Chọn file .apk hoặc archive bất kỳ",
                            style = MaterialTheme.typography.titleMedium,
                            color = SentinelColors.TextPrimary
                        )
                        Text(
                            text = "Hoặc dùng 'Quét sâu APK' ngay trên từng app ở tab Ứng dụng",
                            style = MaterialTheme.typography.labelMedium,
                            color = SentinelColors.TextSecondary
                        )
                    }
                }

                HorizontalDivider(color = SentinelColors.GlassRimSoft)

                Text(
                    text = "$iocRuleCount luật IOC • ${dbStats.signatureCount} hash cục bộ (Bloom O(k))",
                    style = MaterialTheme.typography.bodyMedium,
                    fontWeight = FontWeight.Medium,
                    color = SentinelColors.TextPrimary
                )
                Text(
                    text = "DB ngoại tuyến: ${"%.2f".format(dbStats.totalOfflineBytes() / (1024.0 * 1024.0))} MB • IOC: $iocRulesUpdated",
                    style = MaterialTheme.typography.labelMedium,
                    fontFamily = FontFamily.Monospace,
                    color = SentinelColors.TextSecondary
                )

                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(SentinelSpacing.sm)
                ) {
                    LiquidGlassTonalButton(
                        onClick = onUpdateIocRules,
                        enabled = !isUpdatingIoc,
                        accent = SentinelColors.SignalEmerald,
                        modifier = Modifier.weight(1f)
                    ) {
                        if (isUpdatingIoc) {
                            CircularProgressIndicator(modifier = Modifier.size(15.dp), strokeWidth = 2.dp, color = SentinelColors.SignalEmerald)
                        } else {
                            Icon(Icons.Rounded.CloudDownload, contentDescription = null, tint = SentinelColors.SignalEmerald, modifier = Modifier.size(16.dp))
                        }
                        Spacer(Modifier.width(6.dp))
                        Text(if (isUpdatingIoc) "Đang tải" else "Đồng bộ IOC", style = MaterialTheme.typography.labelMedium, color = SentinelColors.TextPrimary)
                    }
                    LiquidGlassTonalButton(
                        onClick = onUpdateBloomDb,
                        enabled = !isUpdatingBloom,
                        accent = SentinelColors.SignalCyan,
                        modifier = Modifier.weight(1f)
                    ) {
                        if (isUpdatingBloom) {
                            CircularProgressIndicator(modifier = Modifier.size(15.dp), strokeWidth = 2.dp, color = SentinelColors.SignalCyan)
                        } else {
                            Icon(Icons.Rounded.Security, contentDescription = null, tint = SentinelColors.SignalCyan, modifier = Modifier.size(16.dp))
                        }
                        Spacer(Modifier.width(6.dp))
                        Text(if (isUpdatingBloom) "Đang tải" else "Tải Bloom DB", style = MaterialTheme.typography.labelMedium, color = SentinelColors.TextPrimary)
                    }
                }
                iocStatusMsg?.let { msg ->
                    Text(msg, style = MaterialTheme.typography.labelMedium, color = SentinelColors.SignalCyan)
                }
                bloomStatusMsg?.let { msg ->
                    Text(msg, style = MaterialTheme.typography.labelMedium, color = SentinelColors.SignalEmerald)
                }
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

            // Verdict, Framework, Entropy & Hashes Card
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
                                    (if (result.dexCount > 0) " • ${result.dexCount} DEX" else "") +
                                    (result.detectedFramework?.let { " • $it" } ?: ""),
                                style = MaterialTheme.typography.labelMedium,
                                color = color
                            )
                        }
                        Spacer(Modifier.width(8.dp))
                        LiquidGlassPill(text = "${result.riskScore}/100", color = color)
                    }

                    // Critical alert pills (Signature Hit / Packer / Debug Cert / Janus / Magic Spoof)
                    FlowRow(
                        horizontalArrangement = Arrangement.spacedBy(6.dp),
                        verticalArrangement = Arrangement.spacedBy(6.dp)
                    ) {
                        result.signatureHit?.let {
                            LiquidGlassPill(text = "MÃ ĐỘC: $it", color = SentinelColors.SignalRed)
                        }
                        result.packerDetected?.let {
                            LiquidGlassPill(text = "PACKER: $it", color = SentinelColors.SignalAmber)
                        }
                        if (result.isDebugCert) {
                            LiquidGlassPill(text = "ANDROID DEBUG CERT", color = SentinelColors.SignalRed)
                        }
                        if (result.isJanusVulnerable) {
                            LiquidGlassPill(text = "JANUS CVE-2017-13156", color = SentinelColors.SignalAmber)
                        }
                        if (result.magicMismatch != null) {
                            LiquidGlassPill(text = "GIẢ MẠO ĐỊNH DẠNG", color = SentinelColors.SignalRed)
                        }
                    }

                    EntropyGauge(entropy = result.entropy)

                    HorizontalDivider(color = SentinelColors.GlassRimSoft)

                    if (result.packageName != null) {
                        KeyValueMonoRow("Package", "${result.packageName} (v${result.versionName ?: "N/A"})")
                    }
                    KeyValueMonoRow("SHA-256", result.sha256)
                    KeyValueMonoRow("MD5", result.md5)

                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(SentinelSpacing.sm)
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
                                CircularProgressIndicator(modifier = Modifier.size(15.dp), strokeWidth = 2.dp, color = SentinelColors.OnSignalEmerald)
                            } else {
                                Icon(Icons.Rounded.Public, contentDescription = null, tint = SentinelColors.OnSignalEmerald, modifier = Modifier.size(16.dp))
                            }
                            Spacer(Modifier.width(6.dp))
                            Text(
                                text = if (isCheckingVt) "Đang tra..." else "VirusTotal",
                                style = MaterialTheme.typography.labelMedium,
                                fontWeight = FontWeight.SemiBold,
                                color = SentinelColors.OnSignalEmerald
                            )
                        }
                    }

                    result.virusTotalSummary?.let { vt ->
                        Text(vt, style = MaterialTheme.typography.bodyMedium, color = SentinelColors.SignalCyan)
                    }
                }
            }

            // Certificate X.509 & Manifest Structure Card
            if (result.certSubject != null || result.manifestFlags.isNotEmpty() || result.nativeLibs.isNotEmpty()) {
                item(key = "scanner_cert_manifest") {
                    LiquidGlassCard(
                        modifier = Modifier.fillMaxWidth(),
                        accentTint = if (result.isDebugCert) SentinelColors.SignalRed else SentinelColors.SignalCyan
                    ) {
                        Row(
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(8.dp)
                        ) {
                            Icon(
                                imageVector = Icons.Rounded.VerifiedUser,
                                contentDescription = null,
                                tint = if (result.isDebugCert) SentinelColors.SignalRed else SentinelColors.SignalCyan,
                                modifier = Modifier.size(18.dp)
                            )
                            Text(
                                text = "CHỨNG CHỈ X.509 & CẤU TRÚC MANIFEST",
                                style = MaterialTheme.typography.labelMedium,
                                fontFamily = FontFamily.Monospace,
                                color = SentinelColors.SignalCyan
                            )
                        }
                        result.certSubject?.let { subj ->
                            KeyValueMonoRow("Chủ thể ký (X.509)", subj)
                        }
                        result.certSha256?.let { csha ->
                            KeyValueMonoRow("Cert Fingerprint", "${csha.take(32)}...")
                        }
                        if (result.manifestFlags.isNotEmpty()) {
                            HorizontalDivider(color = SentinelColors.GlassRimSoft)
                            result.manifestFlags.forEach { flag ->
                                val flagColor = if (flag.startsWith("Cảnh báo") || flag.startsWith("Rủi ro")) SentinelColors.SignalAmber else SentinelColors.TextSecondary
                                Text("• $flag", style = MaterialTheme.typography.labelMedium, color = flagColor)
                            }
                        }
                        if (result.nativeLibs.isNotEmpty()) {
                            HorizontalDivider(color = SentinelColors.GlassRimSoft)
                            Text(
                                text = "Thư viện Native (${result.nativeLibs.size}): ${result.nativeLibs.take(10).joinToString(", ")}",
                                style = MaterialTheme.typography.labelMedium,
                                fontFamily = FontFamily.Monospace,
                                color = SentinelColors.TextSecondary
                            )
                        }
                    }
                }
            }

            // Embedded Domains Extracted from APK + One-Tap Block to Firewall
            if (result.extractedDomains.isNotEmpty()) {
                item(key = "scanner_domains") {
                    LiquidGlassCard(
                        modifier = Modifier.fillMaxWidth(),
                        accentTint = if (result.flaggedDomains.isNotEmpty()) SentinelColors.SignalRed else SentinelColors.SignalBlue
                    ) {
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            Text(
                                text = "TÊN MIỀN NHÚNG TRONG APK (${result.extractedDomains.size})",
                                style = MaterialTheme.typography.labelMedium,
                                fontFamily = FontFamily.Monospace,
                                color = if (result.flaggedDomains.isNotEmpty()) SentinelColors.SignalRed else SentinelColors.SignalBlue
                            )
                            if (result.flaggedDomains.isNotEmpty()) {
                                LiquidGlassPill(text = "${result.flaggedDomains.size} BỊ GẮN CỜ", color = SentinelColors.SignalRed)
                            }
                        }
                        if (result.flaggedDomains.isNotEmpty()) {
                            result.flaggedDomains.forEach { (dom, reason) ->
                                Text(
                                    text = "• $dom — $reason",
                                    style = MaterialTheme.typography.labelMedium,
                                    fontFamily = FontFamily.Monospace,
                                    color = SentinelColors.SignalRed
                                )
                            }
                            LiquidGlassButton(
                                onClick = {
                                    onBlockApkDomains(result.flaggedDomains.map { it.first })
                                    Toast.makeText(context, "Đã thêm ${result.flaggedDomains.size} tên miền vào Tường lửa!", Toast.LENGTH_SHORT).show()
                                },
                                accent = SentinelColors.SignalRed,
                                contentColor = SentinelColors.BgCanvas,
                                modifier = Modifier.fillMaxWidth()
                            ) {
                                Icon(Icons.Rounded.Block, contentDescription = null, tint = SentinelColors.BgCanvas, modifier = Modifier.size(16.dp))
                                Spacer(Modifier.width(6.dp))
                                Text(
                                    text = "Chặn ngay ${result.flaggedDomains.size} tên miền khả nghi trên VPN",
                                    style = MaterialTheme.typography.labelMedium,
                                    fontWeight = FontWeight.Bold,
                                    color = SentinelColors.BgCanvas
                                )
                            }
                        }
                        val cleanDomains = result.extractedDomains.filter { dom -> result.flaggedDomains.none { it.first == dom } }
                        if (cleanDomains.isNotEmpty()) {
                            Text(
                                text = "Tên miền khác: ${cleanDomains.take(10).joinToString(", ")}",
                                style = MaterialTheme.typography.labelMedium,
                                fontFamily = FontFamily.Monospace,
                                color = SentinelColors.TextSecondary
                            )
                        }
                    }
                }
            }

            // IOC, Suspicious Payloads & OWASP MASTG v2 Card
            if (result.suspiciousEntries.isNotEmpty() || result.iocFindings.isNotEmpty() || result.owaspFindings.isNotEmpty()) {
                item(key = "scanner_findings") {
                    LiquidGlassCard(
                        modifier = Modifier.fillMaxWidth(),
                        accentTint = SentinelColors.SignalAmber
                    ) {
                        if (result.suspiciousEntries.isNotEmpty()) {
                            Text("CẤU TRÚC & PAYLOAD BẤT THƯỜNG (${result.suspiciousEntries.size})", style = MaterialTheme.typography.labelMedium, fontFamily = FontFamily.Monospace, color = SentinelColors.SignalRed)
                            result.suspiciousEntries.forEach { entry ->
                                Text("• $entry", style = MaterialTheme.typography.labelMedium, color = SentinelColors.SignalRed)
                            }
                            HorizontalDivider(color = SentinelColors.GlassRimSoft)
                        }
                        if (result.iocFindings.isNotEmpty()) {
                            Text("DẤU HIỆU YARA-IOC (${result.iocFindings.size})", style = MaterialTheme.typography.labelMedium, fontFamily = FontFamily.Monospace, color = SentinelColors.SignalAmber)
                            result.iocFindings.forEach { ioc ->
                                Text("• $ioc", style = MaterialTheme.typography.labelMedium, color = SentinelColors.TextPrimary)
                            }
                            HorizontalDivider(color = SentinelColors.GlassRimSoft)
                        }
                        if (result.owaspFindings.isNotEmpty()) {
                            Text("ÁNH XẠ OWASP MASTG v2 (${result.owaspFindings.size})", style = MaterialTheme.typography.labelMedium, fontFamily = FontFamily.Monospace, color = SentinelColors.SignalCyan)
                            result.owaspFindings.forEach { ow ->
                                Text("• $ow", style = MaterialTheme.typography.labelMedium, color = SentinelColors.TextSecondary)
                            }
                        }
                    }
                }
            }

            // AI Agent Deep APK Analysis Panel
            item(key = "scanner_ai") {
                AiAgentPanel(
                    report = agentReport,
                    steps = agentSteps,
                    isRunning = isAgentRunning,
                    chatHistory = chatHistory,
                    isAskingAi = isAskingAi,
                    onAskAiQuestion = onAskAiQuestion,
                    onClearChat = onClearChat,
                    buttonLabel = "Phân tích APK này bằng AI Security Agent 3.0",
                    onRun = onAnalyzeWithAi,
                    onAction = onExecuteAgentAction
                )
            }
        }
    }
}
