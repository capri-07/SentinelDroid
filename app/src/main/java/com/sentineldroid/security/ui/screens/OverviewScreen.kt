package com.sentineldroid.security.ui.screens

import androidx.compose.animation.Crossfade
import androidx.compose.animation.animateColorAsState
import androidx.compose.animation.core.tween
import androidx.compose.foundation.clickable
import androidx.compose.foundation.interaction.MutableInteractionSource
import androidx.compose.foundation.interaction.collectIsPressedAsState
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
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
import androidx.compose.material.icons.rounded.FileOpen
import androidx.compose.material.icons.rounded.Lock
import androidx.compose.material.icons.rounded.MoreVert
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
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.TransformOrigin
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.LocalView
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
import com.sentineldroid.security.ui.theme.GlassMetricCounterTile
import com.sentineldroid.security.ui.theme.GlassMetricTile
import com.sentineldroid.security.ui.theme.LiquidGlassButton
import com.sentineldroid.security.ui.theme.LiquidGlassCard
import com.sentineldroid.security.ui.theme.LiquidGlassChip
import com.sentineldroid.security.ui.theme.LiquidGlassPill
import com.sentineldroid.security.ui.theme.LiquidGlassPopoverMenu
import com.sentineldroid.security.ui.theme.LiveTrafficVisualizer
import com.sentineldroid.security.ui.theme.LocalSentinelMotionEnv
import com.sentineldroid.security.ui.theme.PulseStatusDot
import com.sentineldroid.security.ui.theme.SecurityRingGauge
import com.sentineldroid.security.ui.theme.SentinelColors
import com.sentineldroid.security.ui.theme.SentinelHaptics
import com.sentineldroid.security.ui.theme.SentinelMotion
import com.sentineldroid.security.ui.theme.liquidGlassSurface
import com.sentineldroid.security.ui.theme.singleSpecularSweep
import com.sentineldroid.security.ui.theme.tactileScale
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
    val view = LocalView.current
    val motionEnv = LocalSentinelMotionEnv.current
    var showQuickMenu by remember { mutableStateOf(false) }

    val highRiskCount = auditedApps.count { it.riskLevel == RiskLevel.HIGH || it.riskLevel == RiskLevel.CRITICAL }
    val failedChecks = postureReport.checks.filter { !it.passed }
    val overallScore = ((postureReport.score * 0.52) +
        (if (firewallState.isRunning) 24 else 4) +
        (if (dohEnabled) 4 else 0) +
        (if (feedDomainCount > 0) 5 else 0) +
        (15 - (highRiskCount * 3).coerceAtMost(15))).toInt().coerceIn(0, 100)

    // Calm Precision state palette: Idle / Active Protected / Alert
    val targetHeroColor = when {
        firewallState.isRunning && !firewallState.isFilteringPaused && highRiskCount == 0 -> SentinelColors.SignalEmerald
        firewallState.isRunning && firewallState.isFilteringPaused -> SentinelColors.SignalAmber
        !firewallState.isRunning && overallScore < 55 -> SentinelColors.SignalRed
        firewallState.isRunning -> SentinelColors.SignalCyan
        else -> SentinelColors.SignalAmber
    }
    val signalColor by animateColorAsState(
        targetValue = targetHeroColor,
        animationSpec = tween(
            durationMillis = if (motionEnv.reducedMotion) {
                SentinelMotion.DURATION_REDUCED_FADE_MS
            } else {
                SentinelMotion.DURATION_SNAPPY_ENTER_MS
            },
            easing = SentinelMotion.VelvetEnterEasing
        ),
        label = "hero_state_tint"
    )

    LazyColumn(
        contentPadding = PaddingValues(horizontal = 14.dp, vertical = 10.dp),
        verticalArrangement = Arrangement.spacedBy(10.dp)
    ) {
        // Minimal single-line top bar with origin-anchored Liquid Glass Popover
        item(key = "top_bar") {
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .liquidGlassSurface(
                        shape = RoundedCornerShape(22.dp),
                        accentTint = signalColor,
                        topAlpha = 0.16f,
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
                Box {
                    Row {
                        IconButton(
                            onClick = {
                                SentinelHaptics.tick(view)
                                onRefreshAll()
                            },
                            modifier = Modifier.size(38.dp)
                        ) {
                            Icon(Icons.Rounded.Refresh, contentDescription = "Quét lại", tint = SentinelColors.SignalEmerald, modifier = Modifier.size(20.dp))
                        }
                        IconButton(
                            onClick = {
                                SentinelHaptics.tick(view)
                                showQuickMenu = !showQuickMenu
                            },
                            modifier = Modifier.size(38.dp)
                        ) {
                            Icon(Icons.Rounded.MoreVert, contentDescription = "Tác vụ nhanh", tint = SentinelColors.TextSecondary, modifier = Modifier.size(19.dp))
                        }
                    }

                    LiquidGlassPopoverMenu(
                        expanded = showQuickMenu,
                        onDismissRequest = { showQuickMenu = false },
                        accentTint = signalColor,
                        origin = TransformOrigin(1f, 0f)
                    ) {
                        PopoverMenuItem(
                            icon = Icons.Rounded.Shield,
                            label = "Gia cố toàn diện 1 chạm",
                            tint = SentinelColors.SignalEmerald
                        ) {
                            SentinelHaptics.confirm(view)
                            showQuickMenu = false
                            onAutoHardenAll()
                        }
                        PopoverMenuItem(
                            icon = Icons.Rounded.FileOpen,
                            label = "Quét APK / 30+ luật IOC",
                            tint = SentinelColors.SignalCyan
                        ) {
                            SentinelHaptics.tick(view)
                            showQuickMenu = false
                            onNavigateTab(3)
                        }
                        PopoverMenuItem(
                            icon = Icons.Rounded.Share,
                            label = "Xuất báo cáo JSON",
                            tint = SentinelColors.SignalBlue
                        ) {
                            SentinelHaptics.tick(view)
                            showQuickMenu = false
                            onExportReport()
                        }
                    }
                }
            }
        }

        // DoH Firewall / Protection Core Hero:
        // - Tactile press compression (scale 0.96) on core ring -> spring release
        // - Single diagonal specular light sweep on activation (no infinite distracting shimmer)
        // - Slow 3.5s ambient breathing ring (max 0.05 alpha delta)
        item(key = "hero_card") {
            val coreInteraction = remember { MutableInteractionSource() }
            val corePressed by coreInteraction.collectIsPressedAsState()
            val handleShieldToggle = {
                if (firewallState.isRunning) {
                    SentinelHaptics.reject(view)
                } else {
                    SentinelHaptics.confirm(view)
                }
                onToggleVpn()
            }

            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .liquidGlassSurface(
                        shape = RoundedCornerShape(24.dp),
                        accentTint = signalColor,
                        topAlpha = 0.20f,
                        bottomAlpha = 0.07f,
                        strongRim = true
                    )
                    .singleSpecularSweep(
                        triggerKey = firewallState.isRunning,
                        activeGate = firewallState.isRunning,
                        tint = SentinelColors.GlassPrismaticCyan
                    )
                    .padding(14.dp),
                verticalArrangement = Arrangement.spacedBy(12.dp)
            ) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(14.dp)
                ) {
                    Box(
                        modifier = Modifier
                            .tactileScale(
                                pressed = corePressed,
                                pressedScale = SentinelMotion.PRESS_SCALE_HERO
                            )
                            .clip(RoundedCornerShape(56.dp))
                            .clickable(
                                interactionSource = coreInteraction,
                                indication = null,
                                onClick = handleShieldToggle
                            )
                    ) {
                        SecurityRingGauge(
                            score = overallScore,
                            color = signalColor,
                            activeBreathing = firewallState.isRunning && !firewallState.isFilteringPaused,
                            modifier = Modifier.size(112.dp)
                        )
                    }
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
                            animationSpec = tween(
                                durationMillis = if (motionEnv.reducedMotion) {
                                    SentinelMotion.DURATION_REDUCED_FADE_MS
                                } else {
                                    SentinelMotion.DURATION_SNAPPY_ENTER_MS
                                },
                                easing = SentinelMotion.VelvetEnterEasing
                            ),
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

                // 3 roomy, non-jittering tabular-nums KPI tiles
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    GlassMetricCounterTile(
                        label = "Truy vấn",
                        count = firewallState.totalQueries,
                        accent = SentinelColors.SignalCyan,
                        modifier = Modifier.weight(1f)
                    )
                    GlassMetricCounterTile(
                        label = "Đã chặn",
                        count = firewallState.blockedQueries,
                        accent = SentinelColors.SignalAmber,
                        modifier = Modifier.weight(1f)
                    )
                    GlassMetricTile(
                        label = "Tư thế",
                        value = "${postureReport.score}/100",
                        accent = signalColor,
                        modifier = Modifier.weight(1f)
                    )
                }

                LiquidGlassButton(
                    onClick = handleShieldToggle,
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
                            onClick = {
                                SentinelHaptics.confirm(view)
                                onAutoHardenAll()
                            },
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
                    Text(
                        text = totalSaved,
                        style = MaterialTheme.typography.labelMedium.copy(fontFeatureSettings = "tnum"),
                        fontFamily = FontFamily.Monospace,
                        color = SentinelColors.SignalCyan
                    )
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
                    onClick = {
                        SentinelHaptics.tick(view)
                        onNavigateTab(1)
                    }
                )
                HorizontalDivider(color = SentinelColors.GlassRimSoft)
                QuickNavRow(
                    icon = Icons.Rounded.Apps,
                    title = "Ứng dụng (${auditedApps.size})",
                    trailing = if (highRiskCount > 0) "$highRiskCount rủi ro cao" else "An toàn",
                    accent = if (highRiskCount > 0) SentinelColors.SignalAmber else SentinelColors.SignalEmerald,
                    onClick = {
                        SentinelHaptics.tick(view)
                        onNavigateTab(2)
                    }
                )
                HorizontalDivider(color = SentinelColors.GlassRimSoft)
                QuickNavRow(
                    icon = Icons.Rounded.Policy,
                    title = "Tư thế thiết bị",
                    trailing = if (failedChecks.isEmpty()) "14/14 đạt" else "${failedChecks.size} cần xem",
                    accent = if (failedChecks.isEmpty()) SentinelColors.SignalEmerald else SentinelColors.SignalAmber,
                    onClick = {
                        SentinelHaptics.tick(view)
                        onNavigateTab(4)
                    }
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
private fun PopoverMenuItem(
    icon: ImageVector,
    label: String,
    tint: Color,
    onClick: () -> Unit
) {
    val interaction = remember { MutableInteractionSource() }
    val pressed by interaction.collectIsPressedAsState()
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .tactileScale(pressed = pressed, pressedScale = SentinelMotion.PRESS_SCALE_CONTROL)
            .clip(RoundedCornerShape(12.dp))
            .clickable(
                interactionSource = interaction,
                indication = null,
                onClick = onClick
            )
            .padding(horizontal = 10.dp, vertical = 9.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(9.dp)
    ) {
        Icon(imageVector = icon, contentDescription = null, tint = tint, modifier = Modifier.size(17.dp))
        Text(
            text = label,
            style = MaterialTheme.typography.bodyMedium,
            color = SentinelColors.TextPrimary,
            maxLines = 1,
            overflow = TextOverflow.Ellipsis
        )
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
    val interaction = remember { MutableInteractionSource() }
    val pressed by interaction.collectIsPressedAsState()
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .heightIn(min = 44.dp)
            .tactileScale(pressed = pressed, pressedScale = 0.985f)
            .clickable(
                interactionSource = interaction,
                indication = null,
                onClick = onClick
            ),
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
            style = MaterialTheme.typography.labelMedium.copy(fontFeatureSettings = "tnum"),
            color = accent,
            maxLines = 1,
            overflow = TextOverflow.Ellipsis
        )
        Spacer(Modifier.width(4.dp))
        Icon(Icons.Rounded.ChevronRight, contentDescription = null, tint = SentinelColors.TextSecondary, modifier = Modifier.size(18.dp))
    }
}
