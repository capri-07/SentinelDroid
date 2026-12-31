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
import androidx.compose.material.icons.rounded.ChevronRight
import androidx.compose.material.icons.rounded.Dns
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
import com.sentineldroid.security.ui.theme.LiquidGlassPill
import com.sentineldroid.security.ui.theme.LiquidGlassTonalButton
import com.sentineldroid.security.ui.theme.LiveTrafficVisualizer
import com.sentineldroid.security.ui.theme.PulseStatusDot
import com.sentineldroid.security.ui.theme.SecurityRingGauge
import com.sentineldroid.security.ui.theme.SentinelColors
import com.sentineldroid.security.ui.theme.SentinelSpacing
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
    onPauseResumeAds: () -> Unit,
    onAutoHardenAll: () -> Unit,
    onRefreshAll: () -> Unit,
    onNavigateTab: (Int) -> Unit,
    onExportReport: () -> Unit
) {
    val highRiskCount = auditedApps.count { it.riskLevel == RiskLevel.HIGH || it.riskLevel == RiskLevel.CRITICAL }
    val sideloadCount = auditedApps.count { it.isSideloaded }
    val failedChecks = postureReport.checks.filter { !it.passed }
    val overallScore = ((postureReport.score * 0.52) +
        (if (firewallState.isRunning) 24 else 4) +
        (if (dohEnabled) 4 else 0) +
        (if (feedDomainCount > 0) 5 else 0) +
        (15 - (highRiskCount * 3).coerceAtMost(15))).toInt().coerceIn(0, 100)

    val animatedScore by animateIntAsState(
        targetValue = overallScore,
        animationSpec = tween(durationMillis = 560),
        label = "score_counter"
    )
    val signalColor = when {
        overallScore >= 80 -> SentinelColors.SignalEmerald
        overallScore >= 55 -> SentinelColors.SignalAmber
        else -> SentinelColors.SignalRed
    }

    LazyColumn(
        contentPadding = PaddingValues(horizontal = SentinelSpacing.lg, vertical = SentinelSpacing.md),
        verticalArrangement = Arrangement.spacedBy(SentinelSpacing.md)
    ) {
        // Frosted Liquid Glass Top Telemetry Capsule
        item(key = "top_capsule") {
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .liquidGlassSurface(
                        shape = RoundedCornerShape(26.dp),
                        accentTint = signalColor,
                        topAlpha = 0.19f,
                        strongRim = false
                    )
                    .padding(horizontal = SentinelSpacing.md, vertical = 8.dp),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(10.dp),
                    modifier = Modifier.weight(1f)
                ) {
                    PulseStatusDot(
                        active = firewallState.isRunning,
                        color = if (firewallState.isRunning) SentinelColors.SignalEmerald else SentinelColors.SignalAmber,
                        modifier = Modifier.size(16.dp)
                    )
                    Column {
                        Text(
                            text = "SENTINELDROID",
                            style = MaterialTheme.typography.labelMedium,
                            fontWeight = FontWeight.Bold,
                            fontFamily = FontFamily.Monospace,
                            color = SentinelColors.TextPrimary
                        )
                        val modeStr = buildString {
                            append("v${BuildConfig.VERSION_NAME}")
                            append(
                                when {
                                    dohEnabled && dohStrictMode -> " • DoH Strict"
                                    dohEnabled -> " • DoH"
                                    else -> " • UDP"
                                }
                            )
                            if (adBlockEnabled) append(" • AdBlock")
                            if (ipv6VpnEnabled) append(" • v6")
                            if (firewallState.activeNetworkLabel.isNotBlank()) {
                                append(" • ${firewallState.activeNetworkLabel}")
                            }
                        }
                        Text(
                            text = modeStr,
                            style = MaterialTheme.typography.labelMedium,
                            fontFamily = FontFamily.Monospace,
                            color = SentinelColors.TextSecondary,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis
                        )
                    }
                }
                Row {
                    IconButton(onClick = onExportReport, modifier = Modifier.size(42.dp)) {
                        Icon(Icons.Rounded.Share, contentDescription = "Xuất báo cáo JSON", tint = SentinelColors.TextSecondary)
                    }
                    IconButton(onClick = onRefreshAll, modifier = Modifier.size(42.dp)) {
                        Icon(Icons.Rounded.Refresh, contentDescription = "Quét lại toàn hệ thống", tint = SentinelColors.SignalEmerald)
                    }
                }
            }
        }

        // Liquid Glass 3.0 Hero Instrument Card
        item(key = "hero_card") {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .liquidGlassSurface(
                        shape = RoundedCornerShape(28.dp),
                        accentTint = signalColor,
                        topAlpha = 0.22f,
                        bottomAlpha = 0.08f,
                        strongRim = true
                    )
                    .glassShimmer(active = firewallState.isRunning, durationMs = 5200, intensity = 0.09f)
                    .padding(SentinelSpacing.lg),
                verticalArrangement = Arrangement.spacedBy(SentinelSpacing.md)
            ) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(SentinelSpacing.lg)
                ) {
                    SecurityRingGauge(
                        score = animatedScore,
                        color = signalColor,
                        modifier = Modifier.size(128.dp)
                    )
                    Column(
                        modifier = Modifier.weight(1f),
                        verticalArrangement = Arrangement.spacedBy(6.dp)
                    ) {
                        val badgeLabel = when {
                            firewallState.isRunning && firewallState.isFilteringPaused -> "TẠM NGHỈ LỌC QC"
                            firewallState.isRunning -> "LIQUID SHIELD BẬT"
                            else -> "LÁ CHẮN ĐANG TẮT"
                        }
                        val badgeColor = when {
                            firewallState.isRunning && firewallState.isFilteringPaused -> SentinelColors.SignalAmber
                            firewallState.isRunning -> SentinelColors.SignalEmerald
                            else -> SentinelColors.SignalAmber
                        }
                        LiquidGlassPill(text = badgeLabel, color = badgeColor)
                        Crossfade(
                            targetState = firewallState.isRunning,
                            animationSpec = tween(durationMillis = 260),
                            label = "vpn_status_crossfade"
                        ) { running ->
                            Text(
                                text = if (running) "Đang lọc DoH, CNAME & DNSSEC" else "Chưa bật tường lửa DNS",
                                style = MaterialTheme.typography.titleMedium,
                                color = SentinelColors.TextPrimary
                            )
                        }
                        Text(
                            text = "Tư thế 14 lớp: ${postureReport.score}/100 • ${auditedApps.size} app",
                            style = MaterialTheme.typography.labelMedium,
                            color = SentinelColors.TextSecondary
                        )
                        if (lifetimeBlockedTotal > 0L) {
                            Text(
                                text = "Tích lũy đã chặn: $lifetimeBlockedTotal truy vấn",
                                style = MaterialTheme.typography.labelMedium,
                                fontFamily = FontFamily.Monospace,
                                color = SentinelColors.SignalCyan
                            )
                        }
                    }
                }

                // 4 Optical Glass KPI Tiles
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(6.dp)
                ) {
                    GlassMetricTile("Đã lọc", "${firewallState.totalQueries}", SentinelColors.SignalCyan, Modifier.weight(1f))
                    GlassMetricTile("Mã độc", "${firewallState.blockedThreats}", SentinelColors.SignalRed, Modifier.weight(1f))
                    GlassMetricTile("QC/Trk", "${firewallState.blockedAds + firewallState.blockedTrackers}", SentinelColors.SignalAmber, Modifier.weight(1f))
                    GlassMetricTile("DNSSEC", "${firewallState.dnssecVerified}", SentinelColors.SignalEmerald, Modifier.weight(1f))
                }

                // Primary Liquid Glass Power Action + Quick Pause/Harden
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(SentinelSpacing.sm)
                ) {
                    LiquidGlassButton(
                        onClick = onToggleVpn,
                        accent = if (firewallState.isRunning) SentinelColors.SignalRed else SentinelColors.SignalEmerald,
                        contentColor = if (firewallState.isRunning) SentinelColors.BgCanvas else SentinelColors.OnSignalEmerald,
                        modifier = Modifier.weight(1f)
                    ) {
                        Icon(
                            Icons.Rounded.PowerSettingsNew,
                            contentDescription = null,
                            tint = if (firewallState.isRunning) SentinelColors.BgCanvas else SentinelColors.OnSignalEmerald,
                            modifier = Modifier.size(18.dp)
                        )
                        Spacer(Modifier.width(8.dp))
                        Text(
                            text = if (firewallState.isRunning) "Tắt Liquid Shield" else "Kích hoạt Liquid Shield",
                            style = MaterialTheme.typography.titleMedium,
                            color = if (firewallState.isRunning) SentinelColors.BgCanvas else SentinelColors.OnSignalEmerald
                        )
                    }
                    if (firewallState.isRunning) {
                        LiquidGlassTonalButton(
                            onClick = onPauseResumeAds,
                            accent = if (firewallState.isFilteringPaused) SentinelColors.SignalEmerald else SentinelColors.SignalAmber
                        ) {
                            Icon(
                                imageVector = if (firewallState.isFilteringPaused) Icons.Rounded.PlayCircleOutline else Icons.Rounded.PauseCircleOutline,
                                contentDescription = null,
                                tint = if (firewallState.isFilteringPaused) SentinelColors.SignalEmerald else SentinelColors.SignalAmber,
                                modifier = Modifier.size(18.dp)
                            )
                            Spacer(Modifier.width(5.dp))
                            Text(
                                text = if (firewallState.isFilteringPaused) "Lọc lại" else "Nghỉ 5p",
                                style = MaterialTheme.typography.labelMedium,
                                color = SentinelColors.TextPrimary
                            )
                        }
                    } else if (!dohEnabled || !adBlockEnabled || feedDomainCount == 0) {
                        LiquidGlassTonalButton(
                            onClick = onAutoHardenAll,
                            accent = SentinelColors.SignalCyan
                        ) {
                            Icon(
                                imageVector = Icons.Rounded.Shield,
                                contentDescription = null,
                                tint = SentinelColors.SignalCyan,
                                modifier = Modifier.size(18.dp)
                            )
                            Spacer(Modifier.width(5.dp))
                            Text(
                                text = "Gia cố",
                                style = MaterialTheme.typography.labelMedium,
                                color = SentinelColors.TextPrimary
                            )
                        }
                    }
                }
            }
        }

        // Live 30-Bar Optical DNS Traffic Visualizer + Top Blocked Domains
        item(key = "traffic_card") {
            LiquidGlassCard(
                modifier = Modifier.fillMaxWidth(),
                accentTint = SentinelColors.SignalCyan
            ) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Text(
                        text = "LƯU LƯỢNG DNS THỜI GIAN THỰC",
                        style = MaterialTheme.typography.labelMedium,
                        fontFamily = FontFamily.Monospace,
                        color = SentinelColors.SignalCyan
                    )
                    Text(
                        text = "${feedDomainCount + adBlockDomainCount} luật",
                        style = MaterialTheme.typography.labelMedium,
                        fontFamily = FontFamily.Monospace,
                        color = SentinelColors.TextSecondary
                    )
                }
                LiveTrafficVisualizer(
                    logs = firewallState.logs,
                    modifier = Modifier
                        .fillMaxWidth()
                        .height(44.dp)
                )
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween
                ) {
                    Text("Xanh: Cho phép/DNSSEC", style = MaterialTheme.typography.labelMedium, color = SentinelColors.SignalEmerald)
                    Text("Vàng: QC/Trk", style = MaterialTheme.typography.labelMedium, color = SentinelColors.SignalAmber)
                    Text("Đỏ: Độc hại", style = MaterialTheme.typography.labelMedium, color = SentinelColors.SignalRed)
                }

                if (firewallState.topBlockedDomains.isNotEmpty()) {
                    HorizontalDivider(color = SentinelColors.GlassRimSoft)
                    Text(
                        text = "TOP TÊN MIỀN BỊ CHẶN NHIỀU NHẤT",
                        style = MaterialTheme.typography.labelMedium,
                        fontFamily = FontFamily.Monospace,
                        color = SentinelColors.SignalAmber
                    )
                    firewallState.topBlockedDomains.take(4).forEach { (dom, count) ->
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            Text(
                                text = dom,
                                style = MaterialTheme.typography.labelMedium,
                                fontFamily = FontFamily.Monospace,
                                color = SentinelColors.TextPrimary,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis,
                                modifier = Modifier.weight(1f)
                            )
                            Spacer(Modifier.width(8.dp))
                            LiquidGlassPill(text = "${count}x", color = SentinelColors.SignalAmber)
                        }
                    }
                }
            }
        }

        // Quick Module Telemetry Navigation Glass Card
        item(key = "telemetry_nav") {
            LiquidGlassCard(
                modifier = Modifier.fillMaxWidth(),
                accentTint = SentinelColors.SignalEmerald
            ) {
                TelemetryNavRow(
                    icon = Icons.Rounded.Dns,
                    title = "Tường lửa DoH, VPN & AdBlock",
                    subtitle = if (firewallState.isRunning) {
                        "Đang chạy • ${firewallState.upstreamDns} • Chặn ${firewallState.blockedQueries} truy vấn"
                    } else {
                        "Chưa bật • Hỗ trợ DoH Strict, DNSSEC, Benchmark & Split-Tunnel"
                    },
                    accent = if (firewallState.isRunning) SentinelColors.SignalEmerald else SentinelColors.SignalAmber,
                    onClick = { onNavigateTab(1) }
                )
                HorizontalDivider(color = SentinelColors.GlassRimSoft)
                TelemetryNavRow(
                    icon = Icons.Rounded.Apps,
                    title = "Kiểm toán ứng dụng (${auditedApps.size})",
                    subtitle = if (highRiskCount > 0) {
                        "$highRiskCount rủi ro cao • $sideloadCount cài ngoài Play Store"
                    } else {
                        "Không thấy ứng dụng nguy hiểm • $sideloadCount sideload"
                    },
                    accent = if (highRiskCount > 0) SentinelColors.SignalAmber else SentinelColors.SignalEmerald,
                    onClick = { onNavigateTab(2) }
                )
                HorizontalDivider(color = SentinelColors.GlassRimSoft)
                TelemetryNavRow(
                    icon = Icons.Rounded.Policy,
                    title = "Tư thế thiết bị 14 lớp (${postureReport.score}/100)",
                    subtitle = if (failedChecks.isEmpty()) {
                        "Toàn bộ 14 kiểm tra bảo mật đạt chuẩn"
                    } else {
                        "${failedChecks.size} mục cần xem: ${failedChecks.take(2).joinToString(", ") { it.title }}"
                    },
                    accent = if (failedChecks.isEmpty()) SentinelColors.SignalEmerald else SentinelColors.SignalAmber,
                    onClick = { onNavigateTab(4) }
                )
            }
        }

        // AI Security Agent 3.0 Panel
        item(key = "ai_agent") {
            AiAgentPanel(
                report = agentReport,
                steps = agentSteps,
                isRunning = isAgentRunning,
                chatHistory = chatHistory,
                isAskingAi = isAskingAi,
                onAskAiQuestion = onAskAiQuestion,
                onClearChat = onClearChat,
                buttonLabel = "Chạy AI Security Agent 3.0 (Đối chiếu toàn máy)",
                onRun = onRunAiAgent,
                onAction = onExecuteAgentAction
            )
        }
    }
}

@Composable
private fun TelemetryNavRow(
    icon: ImageVector,
    title: String,
    subtitle: String,
    accent: Color,
    onClick: () -> Unit
) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .heightIn(min = 52.dp)
            .clickable(onClick = onClick)
            .padding(vertical = 4.dp),
        verticalAlignment = Alignment.CenterVertically
    ) {
        Icon(
            imageVector = icon,
            contentDescription = null,
            tint = accent,
            modifier = Modifier.size(20.dp)
        )
        Spacer(Modifier.width(12.dp))
        Column(Modifier.weight(1f)) {
            Text(
                text = title,
                style = MaterialTheme.typography.bodyMedium,
                fontWeight = FontWeight.SemiBold,
                color = SentinelColors.TextPrimary
            )
            Text(
                text = subtitle,
                style = MaterialTheme.typography.labelMedium,
                color = SentinelColors.TextSecondary,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis
            )
        }
        Icon(
            imageVector = Icons.Rounded.ChevronRight,
            contentDescription = null,
            tint = SentinelColors.TextSecondary,
            modifier = Modifier.size(20.dp)
        )
    }
}
