package com.sentineldroid.security.ui.screens

import androidx.compose.animation.Crossfade
import androidx.compose.animation.core.animateIntAsState
import androidx.compose.animation.core.tween
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Apps
import androidx.compose.material.icons.rounded.Block
import androidx.compose.material.icons.rounded.ChevronRight
import androidx.compose.material.icons.rounded.Dns
import androidx.compose.material.icons.rounded.Lock
import androidx.compose.material.icons.rounded.PauseCircleOutline
import androidx.compose.material.icons.rounded.PlayCircleOutline
import androidx.compose.material.icons.rounded.Policy
import androidx.compose.material.icons.rounded.PowerSettingsNew
import androidx.compose.material.icons.rounded.Refresh
import androidx.compose.material.icons.rounded.Share
import androidx.compose.material.icons.rounded.Shield
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import com.sentineldroid.security.BuildConfig
import com.sentineldroid.security.ai.AgentAction
import com.sentineldroid.security.ai.AgentReport
import com.sentineldroid.security.ai.AgentStep
import com.sentineldroid.security.ai.AiChatTurn
import com.sentineldroid.security.posture.PostureReport
import com.sentineldroid.security.scanner.AuditedApp
import com.sentineldroid.security.scanner.RiskLevel
import com.sentineldroid.security.ui.components.AiAgentPanel
import com.sentineldroid.security.ui.theme.GlassMetricTile
import com.sentineldroid.security.ui.theme.LiquidGlassButton
import com.sentineldroid.security.ui.theme.LiquidGlassCard
import com.sentineldroid.security.ui.theme.LiquidGlassChip
import com.sentineldroid.security.ui.theme.LiquidGlassPill
import com.sentineldroid.security.ui.theme.LiveTrafficVisualizer
import com.sentineldroid.security.ui.theme.PulseStatusDot
import com.sentineldroid.security.ui.theme.SecurityRingGauge
import com.sentineldroid.security.ui.theme.SentinelColors
import com.sentineldroid.security.ui.theme.glassShimmer
import com.sentineldroid.security.ui.theme.liquidGlassSurface
import com.sentineldroid.security.vpn.FirewallUiState

@Composable
fun OverviewScreen(
    firewallState: FirewallUiState,
    dohEnabled: Boolean,
    dohStrictMode: Boolean,
    adBlockEnabled: Boolean,
    ipv6VpnEnabled: Boolean,
    adBlockDomainCount: Int,
    lifetimeBlockedTotal: Long,
    postureReport: PostureReport,
    auditedApps: List<AuditedApp>,
    feedDomainCount: Int,
    agentReport: AgentReport?,
    agentSteps: List<AgentStep>,
    isAgentRunning: Boolean,
    chatHistory: List<AiChatTurn>,
    isAskingAi: Boolean,
    onAskAiQuestion: (String) -> Unit,
    onClearChat: () -> Unit,
    onRunAiAgent: () -> Unit,
    onExecuteAgentAction: (AgentAction) -> Unit,
    onToggleVpn: () -> Unit,
    onToggleDoh: (Boolean) -> Unit,
    onToggleAdBlock: (Boolean) -> Unit,
    onPauseResumeAds: () -> Unit,
    onAutoHardenAll: () -> Unit,
    onRefreshAll: () -> Unit,
    onNavigateTab: (Int) -> Unit,
    onExportReport: () -> Unit
) {
    val highRiskCount = auditedApps.count { it.riskLevel == RiskLevel.HIGH || it.riskLevel == RiskLevel.CRITICAL }
    val failedChecks = postureReport.checks.filter { !it.passed }
    val overallScore = ((postureReport.score * 0.52) +
        (if (firewallState.isRunning) 24 else 4) +
        (if (dohEnabled) 4 else 0) +
        (if (feedDomainCount > 0) 5 else 0) +
        (15 - (highRiskCount * 3).coerceAtMost(15))).toInt().coerceIn(0, 100)

    val animatedScore by animateIntAsState(
        targetValue = overallScore,
        animationSpec = tween(durationMillis = 520),
        label = "score_counter"
    )
    val signalColor = when {
        overallScore >= 80 -> SentinelColors.SignalEmerald
        overallScore >= 55 -> SentinelColors.SignalAmber
        else -> SentinelColors.SignalRed
    }

    LazyColumn(
        contentPadding = PaddingValues(horizontal = 14.dp, vertical = 10.dp),
        verticalArrangement = Arrangement.spacedBy(10.dp)
    ) {
        // Minimal single-line top bar
        item(key = "top_bar") {
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .liquidGlassSurface(
                        shape = RoundedCornerShape(22.dp),
                        accentTint = signalColor,
                        topAlpha = 0.17f,
                        strongRim = false
                    )
                    .padding(horizontal = 12.dp, vertical = 6.dp),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                    modifier = Modifier.weight(1f)
                ) {
                    PulseStatusDot(
                        active = firewallState.isRunning,
                        color = if (firewallState.isRunning) SentinelColors.SignalEmerald else SentinelColors.SignalAmber,
                        modifier = Modifier.size(14.dp)
                    )
                    Text(
                        text = "SentinelDroid",
                        style = MaterialTheme.typography.titleMedium,
                        fontWeight = FontWeight.Bold,
                        color = SentinelColors.TextPrimary
                    )
                    val netSuffix = if (firewallState.activeNetworkLabel.isNotBlank()) " • ${firewallState.activeNetworkLabel}" else ""
                    Text(
                        text = "v${BuildConfig.VERSION_NAME}$netSuffix",
                        style = MaterialTheme.typography.labelMedium,
                        fontFamily = FontFamily.Monospace,
                        color = SentinelColors.TextSecondary,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis
                    )
                }
                Row {
                    IconButton(onClick = onExportReport, modifier = Modifier.size(38.dp)) {
                        Icon(Icons.Rounded.Share, contentDescription = "Xuất JSON", tint = SentinelColors.TextSecondary, modifier = Modifier.size(19.dp))
                    }
                    IconButton(onClick = onRefreshAll, modifier = Modifier.size(38.dp)) {
                        Icon(Icons.Rounded.Refresh, contentDescription = "Quét lại", tint = SentinelColors.SignalEmerald, modifier = Modifier.size(20.dp))
                    }
                }
            }
        }

        // Clean Hero Card: Ring + Status + 3 Clear KPIs + Main Shield Switch
        item(key = "hero_card") {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .liquidGlassSurface(
                        shape = RoundedCornerShape(24.dp),
                        accentTint = signalColor,
                        topAlpha = 0.21f,
                        bottomAlpha = 0.07f,
                        strongRim = true
                    )
                    .glassShimmer(active = firewallState.isRunning, durationMs = 5400, intensity = 0.08f)
                    .padding(14.dp),
                verticalArrangement = Arrangement.spacedBy(12.dp)
            ) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(14.dp)
                ) {
                    SecurityRingGauge(
                        score = animatedScore,
                        color = signalColor,
                        modifier = Modifier.size(112.dp)
                    )
                    Column(
                        modifier = Modifier.weight(1f),
                        verticalArrangement = Arrangement.spacedBy(5.dp)
                    ) {
                        val badgeLabel = when {
                            firewallState.isRunning && firewallState.isFilteringPaused -> "TẠM NGHỈ QC"
                            firewallState.isRunning -> "ĐANG BẢO VỆ"
                            else -> "ĐANG TẮT"
                        }
                        val badgeColor = when {
                            firewallState.isRunning && firewallState.isFilteringPaused -> SentinelColors.SignalAmber
                            firewallState.isRunning -> SentinelColors.SignalEmerald
                            else -> SentinelColors.SignalAmber
                        }
                        LiquidGlassPill(text = badgeLabel, color = badgeColor)
                        Crossfade(
                            targetState = firewallState.isRunning,
                            animationSpec = tween(220),
                            label = "hero_status"
                        ) { running ->
                            Text(
                                text = if (running) "Lá chắn DNS đang hoạt động" else "Bật để chặn mã độc & QC",
                                style = MaterialTheme.typography.titleMedium,
                                color = SentinelColors.TextPrimary
                            )
                        }
                        val modeLine = buildString {
                            append(if (dohEnabled) (if (dohStrictMode) "DoH Strict" else "DoH") else "UDP")
                            if (adBlockEnabled) append(" • AdBlock")
                            if (ipv6VpnEnabled) append(" • IPv6")
                        }
                        Text(
                            text = modeLine,
                            style = MaterialTheme.typography.labelMedium,
                            fontFamily = FontFamily.Monospace,
                            color = SentinelColors.TextSecondary
                        )
                    }
                }

                // 3 roomy, legible KPI tiles (never truncated on narrow screens)
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    GlassMetricTile("Truy vấn", "${firewallState.totalQueries}", SentinelColors.SignalCyan, Modifier.weight(1f))
                    GlassMetricTile("Đã chặn", "${firewallState.blockedQueries}", SentinelColors.SignalAmber, Modifier.weight(1f))
                    GlassMetricTile("Tư thế", "${postureReport.score}/100", signalColor, Modifier.weight(1f))
                }

                LiquidGlassButton(
                    onClick = onToggleVpn,
                    accent = if (firewallState.isRunning) SentinelColors.SignalRed else SentinelColors.SignalEmerald,
                    contentColor = if (firewallState.isRunning) SentinelColors.BgCanvas else SentinelColors.OnSignalEmerald,
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Icon(Icons.Rounded.PowerSettingsNew, contentDescription = null, modifier = Modifier.size(18.dp))
                    Spacer(Modifier.width(8.dp))
                    Text(
                        text = if (firewallState.isRunning) "Tắt Liquid Shield" else "Bật Liquid Shield",
                        style = MaterialTheme.typography.titleMedium
                    )
                }

                // One-tap Quick Toggles right on Home screen
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(6.dp)
                ) {
                    LiquidGlassChip(
                        label = if (dohEnabled) "DoH: Bật" else "DoH: Tắt",
                        selected = dohEnabled,
                        onClick = { onToggleDoh(!dohEnabled) },
                        accent = SentinelColors.SignalCyan,
                        leadingIcon = Icons.Rounded.Lock,
                        modifier = Modifier.weight(1f)
                    )
                    LiquidGlassChip(
                        label = if (adBlockEnabled) "Chặn QC" else "QC: Tắt",
                        selected = adBlockEnabled,
                        onClick = { onToggleAdBlock(!adBlockEnabled) },
                        accent = SentinelColors.SignalAmber,
                        leadingIcon = Icons.Rounded.Block,
                        modifier = Modifier.weight(1f)
                    )
                    if (firewallState.isRunning) {
                        LiquidGlassChip(
                            label = if (firewallState.isFilteringPaused) "Lọc lại" else "Nghỉ 5p",
                            selected = firewallState.isFilteringPaused,
                            onClick = onPauseResumeAds,
                            accent = SentinelColors.SignalEmerald,
                            leadingIcon = if (firewallState.isFilteringPaused) Icons.Rounded.PlayCircleOutline else Icons.Rounded.PauseCircleOutline,
                            modifier = Modifier.weight(1f)
                        )
                    } else {
                        LiquidGlassChip(
                            label = "Gia cố",
                            selected = false,
                            onClick = onAutoHardenAll,
                            accent = SentinelColors.SignalEmerald,
                            leadingIcon = Icons.Rounded.Shield,
                            modifier = Modifier.weight(1f)
                        )
                    }
                }
            }
        }

        // Combined Compact Traffic + 3 Shortcut Rows Card
        item(key = "summary_card") {
            LiquidGlassCard(
                modifier = Modifier.fillMaxWidth(),
                accentTint = SentinelColors.SignalCyan
            ) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Text("Lưu lượng DNS", style = MaterialTheme.typography.titleMedium, color = SentinelColors.TextPrimary)
                    val totalSaved = if (lifetimeBlockedTotal > 0L) "Tổng chặn: $lifetimeBlockedTotal" else "${feedDomainCount + adBlockDomainCount} luật"
                    Text(totalSaved, style = MaterialTheme.typography.labelMedium, fontFamily = FontFamily.Monospace, color = SentinelColors.SignalCyan)
                }
                LiveTrafficVisualizer(
                    logs = firewallState.logs,
                    modifier = Modifier
                        .fillMaxWidth()
                        .height(34.dp)
                )
                HorizontalDivider(color = SentinelColors.GlassRimSoft)

                QuickNavRow(
                    icon = Icons.Rounded.Dns,
                    title = "Tường lửa & Nhật ký",
                    trailing = if (firewallState.isRunning) "${firewallState.upstreamDns} • ${firewallState.blockedQueries} chặn" else "Đang tắt",
                    accent = if (firewallState.isRunning) SentinelColors.SignalEmerald else SentinelColors.SignalAmber,
                    onClick = { onNavigateTab(1) }
                )
                HorizontalDivider(color = SentinelColors.GlassRimSoft)
                QuickNavRow(
                    icon = Icons.Rounded.Apps,
                    title = "Ứng dụng (${auditedApps.size})",
                    trailing = if (highRiskCount > 0) "$highRiskCount rủi ro cao" else "An toàn",
                    accent = if (highRiskCount > 0) SentinelColors.SignalAmber else SentinelColors.SignalEmerald,
                    onClick = { onNavigateTab(2) }
                )
                HorizontalDivider(color = SentinelColors.GlassRimSoft)
                QuickNavRow(
                    icon = Icons.Rounded.Policy,
                    title = "Tư thế thiết bị",
                    trailing = if (failedChecks.isEmpty()) "14/14 đạt" else "${failedChecks.size} cần xem",
                    accent = if (failedChecks.isEmpty()) SentinelColors.SignalEmerald else SentinelColors.SignalAmber,
                    onClick = { onNavigateTab(4) }
                )
            }
        }

        // Compact AI Security Agent Card
        item(key = "ai_agent") {
            AiAgentPanel(
                report = agentReport,
                steps = agentSteps,
                isRunning = isAgentRunning,
                chatHistory = chatHistory,
                isAskingAi = isAskingAi,
                onAskAiQuestion = onAskAiQuestion,
                onClearChat = onClearChat,
                buttonLabel = "Quét AI toàn máy",
                onRun = onRunAiAgent,
                onAction = onExecuteAgentAction
            )
        }
    }
}

@Composable
private fun QuickNavRow(
    icon: ImageVector,
    title: String,
    trailing: String,
    accent: Color,
    onClick: () -> Unit
) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .heightIn(min = 44.dp)
            .clickable(onClick = onClick),
        verticalAlignment = Alignment.CenterVertically
    ) {
        Icon(imageVector = icon, contentDescription = null, tint = accent, modifier = Modifier.size(19.dp))
        Spacer(Modifier.width(10.dp))
        Text(
            text = title,
            style = MaterialTheme.typography.bodyMedium,
            fontWeight = FontWeight.Medium,
            color = SentinelColors.TextPrimary,
            modifier = Modifier.weight(1f),
            maxLines = 1,
            overflow = TextOverflow.Ellipsis
        )
        Text(
            text = trailing,
            style = MaterialTheme.typography.labelMedium,
            color = accent,
            maxLines = 1,
            overflow = TextOverflow.Ellipsis
        )
        Spacer(Modifier.width(4.dp))
        Icon(Icons.Rounded.ChevronRight, contentDescription = null, tint = SentinelColors.TextSecondary, modifier = Modifier.size(18.dp))
    }
}
