package com.sentineldroid.security.ui

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.net.Uri
import android.provider.Settings
import android.widget.Toast
import androidx.compose.animation.AnimatedContent
import androidx.compose.animation.AnimatedVisibility
import androidx.compose.animation.Crossfade
import androidx.compose.animation.animateContentSize
import androidx.compose.animation.core.RepeatMode
import androidx.compose.animation.core.animateFloat
import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.animation.core.animateIntAsState
import androidx.compose.animation.core.infiniteRepeatable
import androidx.compose.animation.core.rememberInfiniteTransition
import androidx.compose.animation.core.spring
import androidx.compose.animation.core.tween
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.animation.slideInVertically
import androidx.compose.animation.togetherWith
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Apps
import androidx.compose.material.icons.rounded.AutoAwesome
import androidx.compose.material.icons.rounded.Block
import androidx.compose.material.icons.rounded.BugReport
import androidx.compose.material.icons.rounded.Check
import androidx.compose.material.icons.rounded.CheckCircle
import androidx.compose.material.icons.rounded.Close
import androidx.compose.material.icons.rounded.CloudDownload
import androidx.compose.material.icons.rounded.ContentCopy
import androidx.compose.material.icons.rounded.DeleteForever
import androidx.compose.material.icons.rounded.DeleteOutline
import androidx.compose.material.icons.rounded.Dns
import androidx.compose.material.icons.rounded.ExpandLess
import androidx.compose.material.icons.rounded.ExpandMore
import androidx.compose.material.icons.rounded.FileOpen
import androidx.compose.material.icons.rounded.Pause
import androidx.compose.material.icons.rounded.PlayArrow
import androidx.compose.material.icons.rounded.Policy
import androidx.compose.material.icons.rounded.PowerSettingsNew
import androidx.compose.material.icons.rounded.Refresh
import androidx.compose.material.icons.rounded.Search
import androidx.compose.material.icons.rounded.Security
import androidx.compose.material.icons.rounded.Send
import androidx.compose.material.icons.rounded.Settings
import androidx.compose.material.icons.rounded.Share
import androidx.compose.material.icons.rounded.Shield
import androidx.compose.material.icons.rounded.Speed
import androidx.compose.material.icons.rounded.Tune
import androidx.compose.material.icons.rounded.Visibility
import androidx.compose.material.icons.rounded.VisibilityOff
import androidx.compose.material.icons.rounded.WarningAmber
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.FilterChip
import androidx.compose.material3.FilterChipDefaults
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.NavigationBarItemDefaults
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.OutlinedTextFieldDefaults
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Switch
import androidx.compose.material3.SwitchDefaults
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.geometry.CornerRadius
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.input.VisualTransformation
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.window.Dialog
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.sentineldroid.security.BuildConfig
import com.sentineldroid.security.ai.AgentAction
import com.sentineldroid.security.ai.AgentActionType
import com.sentineldroid.security.ai.AgentReport
import com.sentineldroid.security.ai.AgentStep
import com.sentineldroid.security.ai.AgentStepState
import com.sentineldroid.security.data.SentinelPrefs
import com.sentineldroid.security.posture.PostureReport
import com.sentineldroid.security.scanner.AuditedApp
import com.sentineldroid.security.scanner.FileScanResult
import com.sentineldroid.security.scanner.RiskLevel
import com.sentineldroid.security.scanner.SignatureDbStats
import com.sentineldroid.security.ui.theme.LaserScanOverlay
import com.sentineldroid.security.ui.theme.LiquidGlassBackdrop
import com.sentineldroid.security.ui.theme.LiquidGlassCard
import com.sentineldroid.security.ui.theme.LiquidGlassPill
import com.sentineldroid.security.ui.theme.PulseStatusDot
import com.sentineldroid.security.ui.theme.SecurityRingGauge
import com.sentineldroid.security.ui.theme.SentinelBootSplash
import com.sentineldroid.security.ui.theme.SentinelColors
import com.sentineldroid.security.ui.theme.SentinelSpacing
import com.sentineldroid.security.ui.theme.glassShimmer
import com.sentineldroid.security.ui.theme.liquidGlassSurface
import com.sentineldroid.security.updater.AppUpdater
import com.sentineldroid.security.updater.UpdateInfo
import com.sentineldroid.security.vpn.BlockCategory
import com.sentineldroid.security.vpn.DnsCache
import com.sentineldroid.security.vpn.DnsLogEntry
import com.sentineldroid.security.vpn.DoHResolver
import com.sentineldroid.security.vpn.DohStats
import com.sentineldroid.security.vpn.FirewallState
import com.sentineldroid.security.vpn.FirewallUiState
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.json.JSONArray
import org.json.JSONObject
import java.io.File

@Composable
fun MainScreen(
    firewallState: FirewallUiState,
    dohStats: DohStats,
    postureReport: PostureReport,
    auditedApps: List<AuditedApp>,
    isAuditingApps: Boolean,
    auditSystemApps: Boolean,
    onToggleAuditSystemApps: (Boolean) -> Unit,
    fileScanResult: FileScanResult?,
    isScanningFile: Boolean,
    isCheckingVt: Boolean,
    feedDomainCount: Int,
    feedLastUpdated: String,
    lastFeedDelta: Int,
    isUpdatingFeeds: Boolean,
    feedStatusMsg: String?,
    dohEnabled: Boolean,
    dnsRebindProtection: Boolean,
    cnameUnmasking: Boolean,
    adBlockEnabled: Boolean,
    strictAdBlock: Boolean,
    zeroIpBlockResponse: Boolean,
    ipv6VpnEnabled: Boolean,
    autoStartOnBoot: Boolean,
    adBlockDomainCount: Int,
    autoUpdateFeeds: Boolean,
    autoUpdateWifiOnly: Boolean,
    isAutoUpdateScheduled: Boolean,
    isTestingDoh: Boolean,
    dohBenchmarkMsg: String?,
    onBenchmarkDoh: () -> Unit,
    prefs: SentinelPrefs,
    onToggleVpn: () -> Unit,
    onReloadVpn: () -> Unit,
    onToggleDoh: (Boolean) -> Unit,
    onToggleDnsRebind: (Boolean) -> Unit,
    onToggleCnameUnmasking: (Boolean) -> Unit,
    onToggleAdBlock: (Boolean) -> Unit,
    onToggleStrictAdBlock: (Boolean) -> Unit,
    onToggleZeroIp: (Boolean) -> Unit,
    onToggleIpv6Vpn: (Boolean) -> Unit,
    onToggleAutoStartBoot: (Boolean) -> Unit,
    onToggleAutoUpdate: (Boolean) -> Unit,
    onToggleWifiOnly: (Boolean) -> Unit,
    onRefreshAll: () -> Unit,
    onUpdateFeeds: () -> Unit,
    agentReport: AgentReport?,
    agentSteps: List<AgentStep>,
    isAgentRunning: Boolean,
    aiQaAnswer: Pair<String, String>?,
    isAskingAi: Boolean,
    onAskAiQuestion: (String) -> Unit,
    onRunAiAgent: (FileScanResult?) -> Unit,
    onExecuteAgentAction: (AgentAction, () -> Unit) -> Unit,
    dbStats: SignatureDbStats,
    iocRuleCount: Int,
    iocRulesUpdated: String,
    isUpdatingIoc: Boolean,
    iocStatusMsg: String?,
    onUpdateIocRules: () -> Unit,
    isUpdatingBloom: Boolean,
    bloomStatusMsg: String?,
    onUpdateBloomDb: () -> Unit,
    onPickFile: () -> Unit,
    onDeepScanInstalledApp: (String, () -> Unit) -> Unit,
    onCheckVirusTotal: () -> Unit
) {
    var selectedTab by rememberSaveable { mutableIntStateOf(0) }
    var showBootSplash by rememberSaveable { mutableStateOf(true) }
    var pendingUpdateInfo by remember { mutableStateOf<UpdateInfo?>(null) }
    var showUpdateDialog by remember { mutableStateOf(false) }
    val context = LocalContext.current

    LaunchedEffect(showBootSplash) {
        if (!showBootSplash && prefs.autoCheckAppUpdate) {
            val now = System.currentTimeMillis()
            if (now - prefs.lastUpdateCheckMs >= AppUpdater.AUTO_CHECK_COOLDOWN_MS) {
                val res = withContext(Dispatchers.IO) {
                    AppUpdater.checkLatest(BuildConfig.VERSION_NAME)
                }
                res.onSuccess { info ->
                    prefs.lastUpdateCheckMs = now
                    if (info.isUpdateAvailable && info.latestVersion != prefs.dismissedUpdateVersion) {
                        pendingUpdateInfo = info
                        showUpdateDialog = true
                    }
                }
            }
        }
    }

    Box(modifier = Modifier.fillMaxSize()) {
        LiquidGlassBackdrop(armed = firewallState.isRunning) {
            Scaffold(
                containerColor = Color.Transparent,
                bottomBar = {
                    Box(
                        modifier = Modifier
                            .fillMaxWidth()
                            .navigationBarsPadding()
                            .padding(horizontal = SentinelSpacing.md, vertical = SentinelSpacing.sm)
                            .liquidGlassSurface(
                                shape = RoundedCornerShape(30.dp),
                                accentTint = if (firewallState.isRunning) SentinelColors.SignalEmerald else SentinelColors.SignalBlue,
                                topAlpha = 0.20f,
                                bottomAlpha = 0.07f,
                                strongRim = true
                            )
                    ) {
                        NavigationBar(
                            containerColor = Color.Transparent,
                            tonalElevation = 0.dp,
                            windowInsets = WindowInsets(0, 0, 0, 0)
                        ) {
                            val tabs = listOf(
                                Triple(0, "Tổng quan", Icons.Rounded.Shield),
                                Triple(1, "Tường lửa", Icons.Rounded.Dns),
                                Triple(2, "Ứng dụng", Icons.Rounded.Apps),
                                Triple(3, "Quét file", Icons.Rounded.FileOpen),
                                Triple(4, "Hệ thống", Icons.Rounded.Policy)
                            )
                            tabs.forEach { (idx, label, icon) ->
                                val isSelected = selectedTab == idx
                                val iconScale by animateFloatAsState(
                                    targetValue = if (isSelected) 1.16f else 1.0f,
                                    animationSpec = spring(dampingRatio = 0.55f, stiffness = 420f),
                                    label = "nav_icon_scale_$idx"
                                )
                                NavigationBarItem(
                                    selected = isSelected,
                                    onClick = { selectedTab = idx },
                                    icon = {
                                        Icon(
                                            imageVector = icon,
                                            contentDescription = label,
                                            modifier = Modifier.graphicsLayer {
                                                scaleX = iconScale
                                                scaleY = iconScale
                                            }
                                        )
                                    },
                                    label = {
                                        Text(
                                            text = label,
                                            style = MaterialTheme.typography.labelMedium,
                                            maxLines = 1,
                                            overflow = TextOverflow.Ellipsis
                                        )
                                    },
                                    colors = NavigationBarItemDefaults.colors(
                                        selectedIconColor = SentinelColors.SignalEmerald,
                                        selectedTextColor = SentinelColors.SignalEmerald,
                                        indicatorColor = SentinelColors.SignalEmerald.copy(alpha = 0.16f),
                                        unselectedIconColor = SentinelColors.TextSecondary,
                                        unselectedTextColor = SentinelColors.TextSecondary
                                    )
                                )
                            }
                        }
                    }
                }
            ) { innerPadding ->
                Box(
                    modifier = Modifier
                        .fillMaxSize()
                        .padding(innerPadding)
                ) {
                    AnimatedContent(
                        targetState = selectedTab,
                        transitionSpec = {
                            (fadeIn(animationSpec = tween(220)) +
                                slideInVertically(animationSpec = tween(220)) { it / 24 }) togetherWith
                                fadeOut(animationSpec = tween(140))
                        },
                        label = "tab_transition"
                    ) { tab ->
                        val handleAction: (AgentAction) -> Unit = { action ->
                            when (action.type) {
                                AgentActionType.OPEN_APPS_TAB -> selectedTab = 2
                                AgentActionType.OPEN_SYSTEM_TAB -> selectedTab = 4
                                else -> onExecuteAgentAction(action) { selectedTab = 3 }
                            }
                        }
                        when (tab) {
                            0 -> OverviewHeroScreen(
                                firewallState = firewallState,
                                dohEnabled = dohEnabled,
                                adBlockEnabled = adBlockEnabled,
                                ipv6VpnEnabled = ipv6VpnEnabled,
                                adBlockDomainCount = adBlockDomainCount,
                                postureReport = postureReport,
                                auditedApps = auditedApps,
                                feedDomainCount = feedDomainCount,
                                agentReport = agentReport,
                                agentSteps = agentSteps,
                                isAgentRunning = isAgentRunning,
                                aiQaAnswer = aiQaAnswer,
                                isAskingAi = isAskingAi,
                                onAskAiQuestion = onAskAiQuestion,
                                onRunAiAgent = { onRunAiAgent(fileScanResult) },
                                onExecuteAgentAction = handleAction,
                                onToggleVpn = onToggleVpn,
                                onRefreshAll = onRefreshAll,
                                onNavigateTab = { selectedTab = it },
                                onExportReport = {
                                    val json = buildJsonReport(
                                        firewallState,
                                        dohStats,
                                        dohEnabled,
                                        adBlockEnabled,
                                        adBlockDomainCount,
                                        autoUpdateFeeds,
                                        autoUpdateWifiOnly,
                                        postureReport,
                                        auditedApps,
                                        feedDomainCount
                                    )
                                    val share = Intent(Intent.ACTION_SEND).apply {
                                        type = "text/plain"
                                        putExtra(Intent.EXTRA_SUBJECT, "SentinelDroid Security Report")
                                        putExtra(Intent.EXTRA_TEXT, json)
                                    }
                                    context.startActivity(Intent.createChooser(share, "Xuất báo cáo JSON"))
                                }
                            )
                            1 -> FirewallDashboardScreen(
                                firewallState = firewallState,
                                dohStats = dohStats,
                                auditedApps = auditedApps,
                                feedDomainCount = feedDomainCount,
                                feedLastUpdated = feedLastUpdated,
                                lastFeedDelta = lastFeedDelta,
                                isUpdatingFeeds = isUpdatingFeeds,
                                feedStatusMsg = feedStatusMsg,
                                dohEnabled = dohEnabled,
                                dnsRebindProtection = dnsRebindProtection,
                                cnameUnmasking = cnameUnmasking,
                                adBlockEnabled = adBlockEnabled,
                                strictAdBlock = strictAdBlock,
                                zeroIpBlockResponse = zeroIpBlockResponse,
                                ipv6VpnEnabled = ipv6VpnEnabled,
                                autoStartOnBoot = autoStartOnBoot,
                                adBlockDomainCount = adBlockDomainCount,
                                autoUpdateFeeds = autoUpdateFeeds,
                                autoUpdateWifiOnly = autoUpdateWifiOnly,
                                isAutoUpdateScheduled = isAutoUpdateScheduled,
                                isTestingDoh = isTestingDoh,
                                dohBenchmarkMsg = dohBenchmarkMsg,
                                onBenchmarkDoh = onBenchmarkDoh,
                                prefs = prefs,
                                onToggleVpn = onToggleVpn,
                                onReloadVpn = onReloadVpn,
                                onToggleDoh = onToggleDoh,
                                onToggleDnsRebind = onToggleDnsRebind,
                                onToggleCnameUnmasking = onToggleCnameUnmasking,
                                onToggleAdBlock = onToggleAdBlock,
                                onToggleStrictAdBlock = onToggleStrictAdBlock,
                                onToggleZeroIp = onToggleZeroIp,
                                onToggleIpv6Vpn = onToggleIpv6Vpn,
                                onToggleAutoStartBoot = onToggleAutoStartBoot,
                                onToggleAutoUpdate = onToggleAutoUpdate,
                                onToggleWifiOnly = onToggleWifiOnly,
                                onUpdateFeeds = onUpdateFeeds
                            )
                            2 -> AppsLedgerScreen(
                                apps = auditedApps,
                                isLoading = isAuditingApps,
                                includeSystem = auditSystemApps,
                                onToggleIncludeSystem = onToggleAuditSystemApps,
                                prefs = prefs,
                                onReloadVpn = onReloadVpn,
                                onDeepScanApp = { pkg ->
                                    onDeepScanInstalledApp(pkg) { selectedTab = 3 }
                                },
                                onRefresh = onRefreshAll
                            )
                            3 -> ScannerWorkbenchScreen(
                                result = fileScanResult,
                                isScanning = isScanningFile,
                                isCheckingVt = isCheckingVt,
                                dbStats = dbStats,
                                iocRuleCount = iocRuleCount,
                                iocRulesUpdated = iocRulesUpdated,
                                isUpdatingIoc = isUpdatingIoc,
                                iocStatusMsg = iocStatusMsg,
                                onUpdateIocRules = onUpdateIocRules,
                                isUpdatingBloom = isUpdatingBloom,
                                bloomStatusMsg = bloomStatusMsg,
                                onUpdateBloomDb = onUpdateBloomDb,
                                agentReport = agentReport,
                                agentSteps = agentSteps,
                                isAgentRunning = isAgentRunning,
                                aiQaAnswer = aiQaAnswer,
                                isAskingAi = isAskingAi,
                                onAskAiQuestion = onAskAiQuestion,
                                onPickFile = onPickFile,
                                onCheckVt = onCheckVirusTotal,
                                onAnalyzeWithAi = {
                                    if (fileScanResult != null) onRunAiAgent(fileScanResult)
                                },
                                onExecuteAgentAction = handleAction
                            )
                            4 -> SystemChecklistScreen(
                                report = postureReport,
                                prefs = prefs,
                                onRefresh = onRefreshAll
                            )
                        }
                    }
                }
            }
        }
        SentinelBootSplash(
            visible = showBootSplash,
            onFinished = { showBootSplash = false }
        )
        val autoUpdateTarget = pendingUpdateInfo
        if (showUpdateDialog && autoUpdateTarget != null) {
            AppUpdateDialog(
                info = autoUpdateTarget,
                onDismiss = { showUpdateDialog = false },
                onSkipVersion = {
                    prefs.dismissedUpdateVersion = autoUpdateTarget.latestVersion
                    showUpdateDialog = false
                }
            )
        }
    }
}

// ── TAB 0: LIQUID GLASS HERO CONSOLE ─────────────────────────────────────────
@Composable
private fun OverviewHeroScreen(
    firewallState: FirewallUiState,
    dohEnabled: Boolean,
    adBlockEnabled: Boolean,
    ipv6VpnEnabled: Boolean,
    adBlockDomainCount: Int,
    postureReport: PostureReport,
    auditedApps: List<AuditedApp>,
    feedDomainCount: Int,
    agentReport: AgentReport?,
    agentSteps: List<AgentStep>,
    isAgentRunning: Boolean,
    aiQaAnswer: Pair<String, String>?,
    isAskingAi: Boolean,
    onAskAiQuestion: (String) -> Unit,
    onRunAiAgent: () -> Unit,
    onExecuteAgentAction: (AgentAction) -> Unit,
    onToggleVpn: () -> Unit,
    onRefreshAll: () -> Unit,
    onNavigateTab: (Int) -> Unit,
    onExportReport: () -> Unit
) {
    val highRiskCount = auditedApps.count { it.riskLevel == RiskLevel.HIGH || it.riskLevel == RiskLevel.CRITICAL }
    val sideloadCount = auditedApps.count { it.isSideloaded }
    val failedChecks = postureReport.checks.filter { !it.passed }
    val overallScore = ((postureReport.score * 0.55) +
        (if (firewallState.isRunning) 25 else 5) +
        (if (feedDomainCount > 0) 5 else 0) +
        (15 - (highRiskCount * 3).coerceAtMost(15))).toInt().coerceIn(0, 100)

    val animatedScore by animateIntAsState(
        targetValue = overallScore,
        animationSpec = tween(durationMillis = 540),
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
        // Frosted Glass Top Telemetry Capsule
        item {
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .liquidGlassSurface(
                        shape = RoundedCornerShape(24.dp),
                        accentTint = signalColor,
                        topAlpha = 0.16f,
                        strongRim = false
                    )
                    .padding(horizontal = SentinelSpacing.md, vertical = 6.dp),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(10.dp)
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
                            append(if (dohEnabled) "DoH" else "UDP")
                            if (adBlockEnabled) append(" • AdBlock")
                            if (ipv6VpnEnabled) append(" • IPv6")
                        }
                        Text(
                            text = "v${BuildConfig.VERSION_NAME} • $modeStr",
                            style = MaterialTheme.typography.labelMedium,
                            fontFamily = FontFamily.Monospace,
                            color = SentinelColors.TextSecondary
                        )
                    }
                }
                Row {
                    IconButton(onClick = onExportReport, modifier = Modifier.size(44.dp)) {
                        Icon(Icons.Rounded.Share, contentDescription = "Xuất báo cáo JSON", tint = SentinelColors.TextSecondary)
                    }
                    IconButton(onClick = onRefreshAll, modifier = Modifier.size(44.dp)) {
                        Icon(Icons.Rounded.Refresh, contentDescription = "Quét lại toàn hệ thống", tint = SentinelColors.SignalEmerald)
                    }
                }
            }
        }

        // Liquid Glass Hero Instrument Card
        item {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .liquidGlassSurface(
                        shape = RoundedCornerShape(26.dp),
                        accentTint = signalColor,
                        topAlpha = 0.20f,
                        bottomAlpha = 0.07f,
                        strongRim = true
                    )
                    .glassShimmer(active = firewallState.isRunning, durationMs = 5200, intensity = 0.08f)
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
                        modifier = Modifier.size(124.dp)
                    )
                    Column(
                        modifier = Modifier.weight(1f),
                        verticalArrangement = Arrangement.spacedBy(6.dp)
                    ) {
                        LiquidGlassPill(
                            text = if (firewallState.isRunning) "LIQUID SHIELD BẬT" else "LÁ CHẮN TẮT",
                            color = if (firewallState.isRunning) SentinelColors.SignalEmerald else SentinelColors.SignalAmber
                        )
                        Crossfade(
                            targetState = firewallState.isRunning,
                            animationSpec = tween(durationMillis = 260),
                            label = "vpn_status_crossfade"
                        ) { running ->
                            Text(
                                text = if (running) "Đang lọc DNS & CNAME ẩn" else "Chưa bật tường lửa DNS",
                                style = MaterialTheme.typography.titleMedium,
                                color = SentinelColors.TextPrimary
                            )
                        }
                        Text(
                            text = "Tư thế ${postureReport.score}/100 • ${auditedApps.size} ứng dụng đã kiểm toán",
                            style = MaterialTheme.typography.labelMedium,
                            color = SentinelColors.TextSecondary
                        )
                    }
                }

                // 3 Frosted Glass KPI Tiles
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(SentinelSpacing.sm)
                ) {
                    GlassMetricTile(
                        label = "Đã lọc",
                        value = "${firewallState.totalQueries}",
                        accent = SentinelColors.SignalBlue,
                        modifier = Modifier.weight(1f)
                    )
                    GlassMetricTile(
                        label = "Chặn độc",
                        value = "${(firewallState.blockedQueries - firewallState.blockedAds).coerceAtLeast(0L)}",
                        accent = SentinelColors.SignalRed,
                        modifier = Modifier.weight(1f)
                    )
                    GlassMetricTile(
                        label = "Chặn QC",
                        value = "${firewallState.blockedAds}",
                        accent = SentinelColors.SignalAmber,
                        modifier = Modifier.weight(1f)
                    )
                }

                Button(
                    onClick = onToggleVpn,
                    shape = MaterialTheme.shapes.medium,
                    colors = ButtonDefaults.buttonColors(
                        containerColor = if (firewallState.isRunning) SentinelColors.SignalRed else SentinelColors.SignalEmerald,
                        contentColor = if (firewallState.isRunning) SentinelColors.BgCanvas else SentinelColors.OnSignalEmerald
                    ),
                    modifier = Modifier
                        .fillMaxWidth()
                        .heightIn(min = 50.dp)
                ) {
                    Icon(Icons.Rounded.PowerSettingsNew, contentDescription = null, modifier = Modifier.size(18.dp))
                    Spacer(Modifier.width(8.dp))
                    Text(
                        text = if (firewallState.isRunning) "Tắt tường lửa Liquid Shield" else "Kích hoạt tường lửa Liquid Shield",
                        style = MaterialTheme.typography.titleMedium
                    )
                }
            }
        }

        // AI Security Agent 2.0 Card
        item {
            AiAgentSection(
                report = agentReport,
                steps = agentSteps,
                isRunning = isAgentRunning,
                aiQaAnswer = aiQaAnswer,
                isAskingAi = isAskingAi,
                onAskAiQuestion = onAskAiQuestion,
                buttonLabel = "Chạy AI Agent 2.0 quét toàn diện",
                onRun = onRunAiAgent,
                onAction = onExecuteAgentAction
            )
        }

        // DNS Spectrum Activity Card
        item {
            LiquidGlassCard(
                modifier = Modifier
                    .fillMaxWidth()
                    .clickable { onNavigateTab(1) },
                accentTint = SentinelColors.SignalEmerald
            ) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Column {
                        Text(
                            "Phổ lưu lượng DNS thời gian thực",
                            style = MaterialTheme.typography.titleMedium,
                            color = SentinelColors.TextPrimary
                        )
                        Text(
                            text = "Xanh: Cho phép • Vàng: Quảng cáo • Đỏ: Mã độc/C2",
                            style = MaterialTheme.typography.labelMedium,
                            color = SentinelColors.TextSecondary
                        )
                    }
                    LiquidGlassPill(
                        text = "${firewallState.blockedQueries}/${firewallState.totalQueries}",
                        color = SentinelColors.SignalEmerald
                    )
                }
                Spacer(Modifier.height(4.dp))
                DnsActivityStrip(
                    logs = firewallState.logs,
                    modifier = Modifier
                        .fillMaxWidth()
                        .height(46.dp)
                        .semantics { contentDescription = "Biểu đồ lưu lượng DNS gần đây, chạm để mở tường lửa" }
                )
            }
        }

        // Frosted Glass Telemetry Ledger Card
        item {
            LiquidGlassCard(
                modifier = Modifier.fillMaxWidth(),
                accentTint = SentinelColors.SignalBlue,
                verticalArrangement = Arrangement.spacedBy(0.dp)
            ) {
                Text(
                    "CHỈ SỐ PHÒNG VỆ",
                    style = MaterialTheme.typography.labelMedium,
                    fontFamily = FontFamily.Monospace,
                    color = SentinelColors.TextSecondary
                )
                Spacer(Modifier.height(4.dp))
                TelemetryLedgerRow(
                    label = "Threat feeds mã độc",
                    value = if (feedDomainCount > 0) "$feedDomainCount domain" else "Chưa tải",
                    valueColor = if (feedDomainCount > 0) SentinelColors.SignalEmerald else SentinelColors.SignalAmber,
                    onClick = { onNavigateTab(1) }
                )
                HorizontalDivider(color = SentinelColors.GlassRimSoft)
                TelemetryLedgerRow(
                    label = "Bộ lọc Quảng cáo & OEM",
                    value = if (!adBlockEnabled) "Đang tắt" else if (adBlockDomainCount > 0) "$adBlockDomainCount domain" else "Nội bộ + Canary",
                    valueColor = if (adBlockEnabled) SentinelColors.SignalEmerald else SentinelColors.TextSecondary,
                    onClick = { onNavigateTab(1) }
                )
                HorizontalDivider(color = SentinelColors.GlassRimSoft)
                TelemetryLedgerRow(
                    label = "Upstream DNS",
                    value = if (dohEnabled) {
                        "${firewallState.upstreamDns} " + (if (DoHResolver.isCircuitOpen()) "[Breaker]" else "[DoH]")
                    } else {
                        "${firewallState.upstreamDns} [UDP]"
                    },
                    valueColor = SentinelColors.SignalBlue,
                    onClick = { onNavigateTab(1) }
                )
                HorizontalDivider(color = SentinelColors.GlassRimSoft)
                TelemetryLedgerRow(
                    label = "Ứng dụng rủi ro cao",
                    value = if (highRiskCount > 0) "$highRiskCount ứng dụng" else "Không có",
                    valueColor = if (highRiskCount > 0) SentinelColors.SignalRed else SentinelColors.SignalEmerald,
                    onClick = { onNavigateTab(2) }
                )
                HorizontalDivider(color = SentinelColors.GlassRimSoft)
                TelemetryLedgerRow(
                    label = "Ứng dụng cài ngoài (sideload)",
                    value = "$sideloadCount",
                    valueColor = if (sideloadCount > 0) SentinelColors.SignalAmber else SentinelColors.TextPrimary,
                    onClick = { onNavigateTab(2) }
                )
            }
        }

        // Device Alerts Glass Card
        item {
            LiquidGlassCard(
                modifier = Modifier.fillMaxWidth(),
                accentTint = if (failedChecks.isEmpty()) SentinelColors.SignalEmerald else SentinelColors.SignalAmber
            ) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Text("Cảnh báo tư thế thiết bị", style = MaterialTheme.typography.titleMedium, color = SentinelColors.TextPrimary)
                    LiquidGlassPill(
                        text = "${failedChecks.size} mục",
                        color = if (failedChecks.isEmpty()) SentinelColors.SignalEmerald else SentinelColors.SignalAmber
                    )
                }
                if (failedChecks.isEmpty()) {
                    Row(
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                        modifier = Modifier.padding(vertical = 4.dp)
                    ) {
                        Icon(Icons.Rounded.CheckCircle, contentDescription = null, tint = SentinelColors.SignalEmerald, modifier = Modifier.size(18.dp))
                        Text(
                            text = "Tất cả 11 kiểm tra an ninh thiết bị đều đạt.",
                            style = MaterialTheme.typography.bodyMedium,
                            color = SentinelColors.SignalEmerald
                        )
                    }
                } else {
                    failedChecks.forEachIndexed { index, check ->
                        if (index > 0) {
                            HorizontalDivider(color = SentinelColors.GlassRimSoft)
                        }
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .clickable { onNavigateTab(4) }
                                .padding(vertical = 6.dp),
                            verticalAlignment = Alignment.Top
                        ) {
                            Icon(
                                Icons.Rounded.WarningAmber,
                                contentDescription = null,
                                tint = SentinelColors.SignalAmber,
                                modifier = Modifier.size(18.dp).padding(top = 2.dp)
                            )
                            Spacer(Modifier.width(SentinelSpacing.sm))
                            Column(Modifier.weight(1f)) {
                                Text(check.title, style = MaterialTheme.typography.bodyMedium, fontWeight = FontWeight.Medium, color = SentinelColors.TextPrimary)
                                Text("${check.status} • ${check.detail}", style = MaterialTheme.typography.labelMedium, color = SentinelColors.TextSecondary)
                            }
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun GlassMetricTile(
    label: String,
    value: String,
    accent: Color,
    modifier: Modifier = Modifier
) {
    Column(
        modifier = modifier
            .liquidGlassSurface(
                shape = RoundedCornerShape(16.dp),
                accentTint = accent,
                topAlpha = 0.14f,
                bottomAlpha = 0.04f,
                strongRim = false
            )
            .padding(horizontal = 10.dp, vertical = 10.dp),
        horizontalAlignment = Alignment.CenterHorizontally,
        verticalArrangement = Arrangement.spacedBy(2.dp)
    ) {
        Text(
            text = value,
            style = MaterialTheme.typography.titleMedium,
            fontFamily = FontFamily.Monospace,
            fontWeight = FontWeight.Bold,
            color = accent,
            maxLines = 1
        )
        Text(
            text = label,
            style = MaterialTheme.typography.labelMedium,
            color = SentinelColors.TextSecondary,
            maxLines = 1
        )
    }
}

@Composable
private fun DnsActivityStrip(logs: List<DnsLogEntry>, modifier: Modifier = Modifier) {
    val recent = remember(logs) { logs.take(24).reversed() }
    Canvas(modifier = modifier) {
        val barCount = 24
        val gap = 4.dp.toPx()
        val barWidth = (size.width - gap * (barCount - 1)) / barCount
        for (i in 0 until barCount) {
            val x = i * (barWidth + gap)
            val entry = recent.getOrNull(i)
            val color = when {
                entry == null -> SentinelColors.GlassRimSoft
                entry.blocked && entry.category == BlockCategory.AD -> SentinelColors.SignalAmber
                entry.blocked -> SentinelColors.SignalRed
                else -> SentinelColors.SignalEmerald
            }
            val barHeight = when {
                entry == null -> size.height * 0.20f
                entry.blocked && entry.category == BlockCategory.AD -> size.height * 0.76f
                entry.blocked -> size.height * 0.94f
                else -> size.height * 0.52f
            }
            val y = size.height - barHeight
            drawRoundRect(
                color = color,
                topLeft = Offset(x, y),
                size = Size(barWidth, barHeight),
                cornerRadius = CornerRadius(3.dp.toPx(), 3.dp.toPx())
            )
        }
    }
}

@Composable
private fun TelemetryLedgerRow(
    label: String,
    value: String,
    valueColor: Color,
    onClick: () -> Unit
) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .heightIn(min = 50.dp)
            .clickable(onClick = onClick)
            .padding(vertical = 10.dp),
        horizontalArrangement = Arrangement.SpaceBetween,
        verticalAlignment = Alignment.CenterVertically
    ) {
        Text(label, style = MaterialTheme.typography.bodyMedium, color = SentinelColors.TextSecondary)
        Text(
            text = value,
            style = MaterialTheme.typography.bodyMedium,
            fontWeight = FontWeight.SemiBold,
            fontFamily = FontFamily.Monospace,
            color = valueColor
        )
    }
}

// ── TAB 1: LIQUID GLASS FIREWALL, DOH, VPN & ADBLOCK CONSOLE ─────────────────
@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun FirewallDashboardScreen(
    firewallState: FirewallUiState,
    dohStats: DohStats,
    auditedApps: List<AuditedApp>,
    feedDomainCount: Int,
    feedLastUpdated: String,
    lastFeedDelta: Int,
    isUpdatingFeeds: Boolean,
    feedStatusMsg: String?,
    dohEnabled: Boolean,
    dnsRebindProtection: Boolean,
    cnameUnmasking: Boolean,
    adBlockEnabled: Boolean,
    strictAdBlock: Boolean,
    zeroIpBlockResponse: Boolean,
    ipv6VpnEnabled: Boolean,
    autoStartOnBoot: Boolean,
    adBlockDomainCount: Int,
    autoUpdateFeeds: Boolean,
    autoUpdateWifiOnly: Boolean,
    isAutoUpdateScheduled: Boolean,
    isTestingDoh: Boolean,
    dohBenchmarkMsg: String?,
    onBenchmarkDoh: () -> Unit,
    prefs: SentinelPrefs,
    onToggleVpn: () -> Unit,
    onReloadVpn: () -> Unit,
    onToggleDoh: (Boolean) -> Unit,
    onToggleDnsRebind: (Boolean) -> Unit,
    onToggleCnameUnmasking: (Boolean) -> Unit,
    onToggleAdBlock: (Boolean) -> Unit,
    onToggleStrictAdBlock: (Boolean) -> Unit,
    onToggleZeroIp: (Boolean) -> Unit,
    onToggleIpv6Vpn: (Boolean) -> Unit,
    onToggleAutoStartBoot: (Boolean) -> Unit,
    onToggleAutoUpdate: (Boolean) -> Unit,
    onToggleWifiOnly: (Boolean) -> Unit,
    onUpdateFeeds: () -> Unit
) {
    val context = LocalContext.current
    var ruleMode by rememberSaveable { mutableIntStateOf(0) } // 0 = Blacklist, 1 = Whitelist
    var domainInput by remember { mutableStateOf("") }
    var customDomains by remember { mutableStateOf(prefs.getCustomBlockedDomains().sorted()) }
    var allowedDomains by remember { mutableStateOf(prefs.getCustomAllowedDomains().sorted()) }
    var selectedDns by remember { mutableStateOf(prefs.upstreamDns) }
    var customDohInput by remember { mutableStateOf(prefs.customDohUrl) }
    var showCustomDohEditor by rememberSaveable { mutableStateOf(prefs.customDohUrl.isNotBlank()) }
    var showSplitTunnel by rememberSaveable { mutableStateOf(false) }
    var bypassPackages by remember { mutableStateOf(prefs.getVpnBypassPackages()) }
    var logFilter by rememberSaveable { mutableIntStateOf(0) }
    var logSearch by rememberSaveable { mutableStateOf("") }

    val cacheStats by DnsCache.stats.collectAsStateWithLifecycle()

    val filteredLogs = remember(firewallState.logs, logFilter, logSearch) {
        val base = when (logFilter) {
            1 -> firewallState.logs.filter { it.blocked }
            2 -> firewallState.logs.filter { it.blocked && it.category == BlockCategory.AD }
            3 -> firewallState.logs.filter { !it.blocked }
            else -> firewallState.logs
        }
        val q = logSearch.trim().lowercase()
        if (q.isEmpty()) base else base.filter { it.domain.contains(q) || it.reason.lowercase().contains(q) }
    }

    LazyColumn(
        contentPadding = PaddingValues(horizontal = SentinelSpacing.lg, vertical = SentinelSpacing.md),
        verticalArrangement = Arrangement.spacedBy(SentinelSpacing.md)
    ) {
        // Master VPN & Live KPIs Glass Card
        item {
            LiquidGlassCard(
                modifier = Modifier.fillMaxWidth(),
                accentTint = if (firewallState.isRunning) SentinelColors.SignalEmerald else SentinelColors.SignalBlue,
                strongRim = true
            ) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Column(Modifier.weight(1f)) {
                        Text("Tường lửa DNS & VPN", style = MaterialTheme.typography.titleLarge, color = SentinelColors.TextPrimary)
                        val activeEndpointLabel = if (dohEnabled) {
                            prefs.activeDohEndpoint().removePrefix("https://").substringBefore("/")
                        } else {
                            "$selectedDns:53 (UDP)"
                        }
                        Text(
                            text = if (firewallState.isRunning) "Đang lọc • $activeEndpointLabel" else "Chưa kích hoạt TUN cục bộ",
                            style = MaterialTheme.typography.labelMedium,
                            color = if (firewallState.isRunning) SentinelColors.SignalEmerald else SentinelColors.TextSecondary,
                            fontFamily = FontFamily.Monospace,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis
                        )
                    }
                    Spacer(Modifier.width(SentinelSpacing.sm))
                    Button(
                        onClick = onToggleVpn,
                        shape = MaterialTheme.shapes.medium,
                        colors = ButtonDefaults.buttonColors(
                            containerColor = if (firewallState.isRunning) SentinelColors.SignalRed else SentinelColors.SignalEmerald,
                            contentColor = if (firewallState.isRunning) SentinelColors.BgCanvas else SentinelColors.OnSignalEmerald
                        ),
                        modifier = Modifier.heightIn(min = 48.dp)
                    ) {
                        Icon(Icons.Rounded.PowerSettingsNew, contentDescription = null, modifier = Modifier.size(16.dp))
                        Spacer(Modifier.width(6.dp))
                        Text(if (firewallState.isRunning) "Dừng" else "Bật", style = MaterialTheme.typography.bodyMedium, fontWeight = FontWeight.SemiBold)
                    }
                }
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(SentinelSpacing.xs)
                ) {
                    GlassMetricTile("Truy vấn", "${firewallState.totalQueries}", SentinelColors.SignalBlue, Modifier.weight(1f))
                    GlassMetricTile("Đã chặn", "${firewallState.blockedQueries}", SentinelColors.SignalRed, Modifier.weight(1f))
                    GlassMetricTile("DoH TB", if (dohStats.avgLatencyMs > 0L) "${dohStats.avgLatencyMs}ms" else "--", SentinelColors.SignalEmerald, Modifier.weight(1f))
                    GlassMetricTile("Cache", "${cacheStats.hitRatePercent()}%", SentinelColors.SignalAmber, Modifier.weight(1f))
                }
            }
        }

        // DoH / DNS Resolver Glass Card
        item {
            LiquidGlassCard(
                modifier = Modifier.fillMaxWidth(),
                accentTint = SentinelColors.SignalBlue
            ) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Text("MÁY CHỦ DNS & DOH (RFC 8484)", style = MaterialTheme.typography.labelMedium, fontFamily = FontFamily.Monospace, color = SentinelColors.SignalBlue)
                    LiquidGlassPill(
                        text = if (dohEnabled) "HTTPS TLS" else "UDP 53",
                        color = if (dohEnabled) SentinelColors.SignalEmerald else SentinelColors.SignalAmber
                    )
                }

                SentinelPrefs.DNS_PRESETS.forEach { (ip, label) ->
                    val isSelected = selectedDns == ip && prefs.customDohUrl.isBlank()
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .heightIn(min = 46.dp)
                            .clip(RoundedCornerShape(12.dp))
                            .background(if (isSelected) SentinelColors.SignalEmerald.copy(alpha = 0.12f) else Color.Transparent)
                            .clickable {
                                selectedDns = ip
                                prefs.upstreamDns = ip
                                if (prefs.customDohUrl.isNotBlank()) {
                                    customDohInput = ""
                                    prefs.customDohUrl = ""
                                }
                            }
                            .padding(horizontal = 10.dp, vertical = 8.dp),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                            Icon(
                                imageVector = Icons.Rounded.Check,
                                contentDescription = if (isSelected) "Đang chọn" else null,
                                tint = if (isSelected) SentinelColors.SignalEmerald else Color.Transparent,
                                modifier = Modifier.size(18.dp)
                            )
                            Text(
                                text = label,
                                style = MaterialTheme.typography.bodyMedium,
                                fontWeight = if (isSelected) FontWeight.SemiBold else FontWeight.Normal,
                                color = if (isSelected) SentinelColors.TextPrimary else SentinelColors.TextSecondary
                            )
                        }
                        Text(ip, style = MaterialTheme.typography.labelMedium, fontFamily = FontFamily.Monospace, color = SentinelColors.SignalBlue)
                    }
                }

                // Custom DoH Endpoint + Live Latency Benchmark
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(SentinelSpacing.sm)
                ) {
                    OutlinedButton(
                        onClick = { showCustomDohEditor = !showCustomDohEditor },
                        shape = MaterialTheme.shapes.medium,
                        modifier = Modifier.weight(1f).heightIn(min = 44.dp)
                    ) {
                        Icon(Icons.Rounded.Tune, contentDescription = null, modifier = Modifier.size(16.dp))
                        Spacer(Modifier.width(6.dp))
                        Text(if (prefs.customDohUrl.isNotBlank()) "DoH riêng (Bật)" else "DoH tùy chỉnh", style = MaterialTheme.typography.labelMedium)
                    }
                    OutlinedButton(
                        onClick = onBenchmarkDoh,
                        enabled = !isTestingDoh,
                        shape = MaterialTheme.shapes.medium,
                        modifier = Modifier.weight(1f).heightIn(min = 44.dp)
                    ) {
                        if (isTestingDoh) {
                            CircularProgressIndicator(modifier = Modifier.size(15.dp), strokeWidth = 2.dp, color = SentinelColors.SignalBlue)
                        } else {
                            Icon(Icons.Rounded.Speed, contentDescription = null, modifier = Modifier.size(16.dp))
                        }
                        Spacer(Modifier.width(6.dp))
                        Text(if (isTestingDoh) "Đang đo..." else "Đo độ trễ DoH", style = MaterialTheme.typography.labelMedium)
                    }
                }

                AnimatedVisibility(visible = showCustomDohEditor) {
                    Column(verticalArrangement = Arrangement.spacedBy(SentinelSpacing.xs)) {
                        OutlinedTextField(
                            value = customDohInput,
                            onValueChange = { customDohInput = it },
                            label = { Text("Custom DoH URL (NextDNS / ControlD / AdGuard)", style = MaterialTheme.typography.labelMedium) },
                            placeholder = { Text("https://dns.nextdns.io/abc123", style = MaterialTheme.typography.bodyMedium) },
                            singleLine = true,
                            shape = MaterialTheme.shapes.medium,
                            colors = glassTextFieldColors(SentinelColors.SignalBlue),
                            modifier = Modifier.fillMaxWidth()
                        )
                        Row(horizontalArrangement = Arrangement.spacedBy(SentinelSpacing.sm)) {
                            Button(
                                onClick = {
                                    prefs.customDohUrl = customDohInput.trim()
                                    DnsCache.clear()
                                    DoHResolver.resetBreaker()
                                },
                                shape = MaterialTheme.shapes.medium,
                                modifier = Modifier.weight(1f).heightIn(min = 44.dp)
                            ) {
                                Text("Áp dụng DoH riêng", style = MaterialTheme.typography.labelMedium)
                            }
                            if (customDohInput.isNotBlank() || prefs.customDohUrl.isNotBlank()) {
                                OutlinedButton(
                                    onClick = {
                                        customDohInput = ""
                                        prefs.customDohUrl = ""
                                        DnsCache.clear()
                                    },
                                    shape = MaterialTheme.shapes.medium,
                                    modifier = Modifier.heightIn(min = 44.dp)
                                ) {
                                    Text("Mặc định", style = MaterialTheme.typography.labelMedium)
                                }
                            }
                        }
                    }
                }

                dohBenchmarkMsg?.let { msg ->
                    Text(msg, style = MaterialTheme.typography.labelMedium, fontFamily = FontFamily.Monospace, color = SentinelColors.SignalEmerald)
                }

                HorizontalDivider(color = SentinelColors.GlassRimSoft)

                GlassSwitchRow(
                    title = "Mã hóa DNS-over-HTTPS (DoH)",
                    subtitle = if (dohEnabled) "Failover đa tầng • ${prefs.activeDohEndpoint()}" else "Đang chạy UDP cổng 53 không mã hóa",
                    checked = dohEnabled,
                    accent = SentinelColors.SignalBlue,
                    onCheckedChange = onToggleDoh
                )
                HorizontalDivider(color = SentinelColors.GlassRimSoft)
                GlassSwitchRow(
                    title = "Bóc tách CNAME ẩn (Anti-Cloaking)",
                    subtitle = "Chặn tracker/C2 núp bóng tên miền con bằng bản ghi CNAME",
                    checked = cnameUnmasking,
                    accent = SentinelColors.SignalEmerald,
                    onCheckedChange = onToggleCnameUnmasking
                )
                HorizontalDivider(color = SentinelColors.GlassRimSoft)
                GlassSwitchRow(
                    title = "Chống tấn công DNS Rebinding",
                    subtitle = "Chặn tên miền công cộng trả về IP router/localhost nội bộ",
                    checked = dnsRebindProtection,
                    accent = SentinelColors.SignalEmerald,
                    onCheckedChange = onToggleDnsRebind
                )

                val breakerOpen = remember(dohStats) { DoHResolver.isCircuitOpen() }
                if (dohEnabled || dohStats.successCount > 0 || dohStats.fallbackCount > 0) {
                    Text(
                        text = "DoH OK: ${dohStats.successCount} | Fallback: ${dohStats.fallbackCount}" +
                            (if (dohStats.lastLatencyMs > 0L) " | Cuối: ${dohStats.lastLatencyMs}ms (TB ${dohStats.avgLatencyMs}ms)" else "") +
                            (if (breakerOpen) " | BREAKER MỞ" else "") +
                            (if (dohStats.lastError.isNotEmpty() && (breakerOpen || dohStats.successCount == 0)) " | ${dohStats.lastError}" else ""),
                        style = MaterialTheme.typography.labelMedium,
                        fontFamily = FontFamily.Monospace,
                        color = if (breakerOpen) SentinelColors.SignalAmber else SentinelColors.TextSecondary
                    )
                }
                if (cacheStats.hits > 0L || cacheStats.misses > 0L || cacheStats.entries > 0) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Text(
                            text = "Cache + Stale: ${cacheStats.hits} hit / ${cacheStats.misses} miss (${cacheStats.hitRatePercent()}%) • ${cacheStats.entries}/1024",
                            style = MaterialTheme.typography.labelMedium,
                            fontFamily = FontFamily.Monospace,
                            color = SentinelColors.SignalEmerald,
                            modifier = Modifier.weight(1f),
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis
                        )
                        if (cacheStats.entries > 0) {
                            TextButton(
                                onClick = { DnsCache.clear() },
                                contentPadding = PaddingValues(horizontal = 8.dp, vertical = 0.dp),
                                modifier = Modifier.heightIn(min = 32.dp)
                            ) {
                                Text("Xóa cache", style = MaterialTheme.typography.labelMedium, color = SentinelColors.TextSecondary)
                            }
                        }
                    }
                }
            }
        }

        // AdBlock & Threat Feed Sync Glass Card
        item {
            LiquidGlassCard(
                modifier = Modifier.fillMaxWidth(),
                accentTint = SentinelColors.SignalAmber
            ) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Column(Modifier.weight(1f)) {
                        Text("CHẶN QUẢNG CÁO & THREAT FEEDS", style = MaterialTheme.typography.labelMedium, fontFamily = FontFamily.Monospace, color = SentinelColors.SignalAmber)
                        Text(
                            text = if (feedDomainCount > 0 || adBlockDomainCount > 0) {
                                "$feedDomainCount mã độc • $adBlockDomainCount quảng cáo"
                            } else {
                                "Đang dùng bộ lọc nội bộ (bấm Cập nhật để tải 200k+ domain)"
                            },
                            style = MaterialTheme.typography.bodyMedium,
                            fontWeight = FontWeight.SemiBold,
                            color = SentinelColors.TextPrimary
                        )
                        Text(
                            text = "Đồng bộ cuối: $feedLastUpdated",
                            style = MaterialTheme.typography.labelMedium,
                            color = SentinelColors.TextSecondary
                        )
                    }
                    Spacer(Modifier.width(SentinelSpacing.sm))
                    OutlinedButton(
                        onClick = onUpdateFeeds,
                        enabled = !isUpdatingFeeds,
                        shape = MaterialTheme.shapes.medium,
                        modifier = Modifier.heightIn(min = 46.dp)
                    ) {
                        if (isUpdatingFeeds) {
                            CircularProgressIndicator(modifier = Modifier.size(16.dp), strokeWidth = 2.dp, color = SentinelColors.SignalEmerald)
                        } else {
                            Icon(Icons.Rounded.CloudDownload, contentDescription = null, modifier = Modifier.size(18.dp))
                        }
                        Spacer(Modifier.width(6.dp))
                        Text(if (isUpdatingFeeds) "Đang tải" else "Cập nhật", style = MaterialTheme.typography.labelMedium)
                    }
                }
                if (lastFeedDelta != 0) {
                    Text(
                        text = if (lastFeedDelta > 0) "Biến động feed: +$lastFeedDelta domain mới" else "Biến động feed: $lastFeedDelta domain",
                        style = MaterialTheme.typography.labelMedium,
                        fontFamily = FontFamily.Monospace,
                        color = SentinelColors.SignalEmerald
                    )
                }
                feedStatusMsg?.let { msg ->
                    Text(msg, style = MaterialTheme.typography.labelMedium, color = SentinelColors.SignalBlue)
                }

                HorizontalDivider(color = SentinelColors.GlassRimSoft)

                GlassSwitchRow(
                    title = "Chặn quảng cáo Web, In-App & OEM",
                    subtitle = "OISD Small + AdGuard DNS + ColorOS/MIUI Ads + Chặn DoH Canary",
                    checked = adBlockEnabled,
                    accent = SentinelColors.SignalAmber,
                    onCheckedChange = onToggleAdBlock
                )
                AnimatedVisibility(visible = adBlockEnabled) {
                    Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                        HorizontalDivider(color = SentinelColors.GlassRimSoft)
                        GlassSwitchRow(
                            title = "Chế độ chặn nghiêm ngặt (Strict + HaGeZi)",
                            subtitle = "Bổ sung HaGeZi Multi Light, chặn telemetry sâu & session replay",
                            checked = strictAdBlock,
                            accent = SentinelColors.SignalAmber,
                            onCheckedChange = onToggleStrictAdBlock
                        )
                    }
                }
                HorizontalDivider(color = SentinelColors.GlassRimSoft)
                GlassSwitchRow(
                    title = "Phản hồi siêu tốc Zero-IP (0.0.0.0 / ::)",
                    subtitle = if (zeroIpBlockResponse) "Đang trả 0.0.0.0/:: giúp trang web đóng khung QC tức thì" else "Đang trả mã lỗi cổ điển NXDOMAIN",
                    checked = zeroIpBlockResponse,
                    accent = SentinelColors.SignalEmerald,
                    onCheckedChange = onToggleZeroIp
                )
                HorizontalDivider(color = SentinelColors.GlassRimSoft)
                GlassSwitchRow(
                    title = "Tự động cập nhật Feed mỗi 24 giờ",
                    subtitle = if (autoUpdateFeeds && isAutoUpdateScheduled) {
                        if (autoUpdateWifiOnly) "Đã lên lịch nền (chỉ Wi-Fi)" else "Đã lên lịch nền (mọi mạng)"
                    } else {
                        "Tắt tự động cập nhật nền"
                    },
                    checked = autoUpdateFeeds,
                    accent = SentinelColors.SignalEmerald,
                    onCheckedChange = onToggleAutoUpdate
                )
                AnimatedVisibility(visible = autoUpdateFeeds) {
                    Row(horizontalArrangement = Arrangement.spacedBy(SentinelSpacing.sm)) {
                        FilterChip(
                            selected = !autoUpdateWifiOnly,
                            onClick = { onToggleWifiOnly(false) },
                            label = { Text("Mọi mạng", style = MaterialTheme.typography.labelMedium) },
                            colors = sentinelChipColors()
                        )
                        FilterChip(
                            selected = autoUpdateWifiOnly,
                            onClick = { onToggleWifiOnly(true) },
                            label = { Text("Chỉ Wi-Fi", style = MaterialTheme.typography.labelMedium) },
                            colors = sentinelChipColors()
                        )
                    }
                }
            }
        }

        // Advanced VPN Dual-Stack, Auto-Boot & Split-Tunneling Glass Card
        item {
            LiquidGlassCard(
                modifier = Modifier.fillMaxWidth(),
                accentTint = SentinelColors.SignalEmerald
            ) {
                Text("CẤU HÌNH VPN NÂNG CAO & SPLIT-TUNNELING", style = MaterialTheme.typography.labelMedium, fontFamily = FontFamily.Monospace, color = SentinelColors.SignalEmerald)

                GlassSwitchRow(
                    title = "Chống rò rỉ DNS IPv6 (Dual-Stack IPv4/v6)",
                    subtitle = "Bắt và lọc cả gói tin UDP DNS qua địa chỉ IPv6 nhà mạng di động",
                    checked = ipv6VpnEnabled,
                    accent = SentinelColors.SignalEmerald,
                    onCheckedChange = onToggleIpv6Vpn
                )
                HorizontalDivider(color = SentinelColors.GlassRimSoft)
                GlassSwitchRow(
                    title = "Tự khởi động VPN khi bật máy",
                    subtitle = "Tự động kích hoạt lại tường lửa sau khi khởi động lại Android",
                    checked = autoStartOnBoot,
                    accent = SentinelColors.SignalEmerald,
                    onCheckedChange = onToggleAutoStartBoot
                )
                HorizontalDivider(color = SentinelColors.GlassRimSoft)

                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .heightIn(min = 46.dp)
                        .clickable { showSplitTunnel = !showSplitTunnel },
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Column(Modifier.weight(1f)) {
                        Text("Split-Tunneling (Ứng dụng bỏ qua VPN)", style = MaterialTheme.typography.bodyMedium, fontWeight = FontWeight.Medium, color = SentinelColors.TextPrimary)
                        Text(
                            text = if (bypassPackages.isEmpty()) "Tất cả ứng dụng đều đi qua tường lửa" else "Đang cho ${bypassPackages.size} ứng dụng đi thẳng không qua VPN",
                            style = MaterialTheme.typography.labelMedium,
                            color = SentinelColors.TextSecondary
                        )
                    }
                    Icon(
                        imageVector = if (showSplitTunnel) Icons.Rounded.ExpandLess else Icons.Rounded.ExpandMore,
                        contentDescription = null,
                        tint = SentinelColors.TextSecondary
                    )
                }

                AnimatedVisibility(visible = showSplitTunnel) {
                    Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                        if (auditedApps.isEmpty()) {
                            Text("Đang tải danh sách ứng dụng...", style = MaterialTheme.typography.labelMedium, color = SentinelColors.TextSecondary)
                        } else {
                            FlowRow(
                                horizontalArrangement = Arrangement.spacedBy(6.dp),
                                verticalArrangement = Arrangement.spacedBy(6.dp)
                            ) {
                                auditedApps.take(30).forEach { app ->
                                    val isBypassed = app.packageName in bypassPackages
                                    FilterChip(
                                        selected = isBypassed,
                                        onClick = {
                                            prefs.setVpnBypassPackage(app.packageName, !isBypassed)
                                            bypassPackages = prefs.getVpnBypassPackages()
                                            onReloadVpn()
                                        },
                                        label = {
                                            Text(
                                                text = app.appName,
                                                style = MaterialTheme.typography.labelMedium,
                                                maxLines = 1,
                                                overflow = TextOverflow.Ellipsis
                                            )
                                        },
                                        colors = sentinelChipColors()
                                    )
                                }
                            }
                            Text(
                                text = "Mẹo: Bạn cũng có thể bật/tắt Bỏ qua VPN cho từng app ở tab Ứng dụng.",
                                style = MaterialTheme.typography.labelMedium,
                                color = SentinelColors.TextSecondary
                            )
                        }
                    }
                }
            }
        }

        // Dual Blacklist & Whitelist Rules Glass Card
        item {
            LiquidGlassCard(
                modifier = Modifier.fillMaxWidth(),
                accentTint = if (ruleMode == 0) SentinelColors.SignalRed else SentinelColors.SignalEmerald
            ) {
                Text("QUẢN LÝ LUẬT TỰ CHẶN & DANH SÁCH CHO PHÉP", style = MaterialTheme.typography.labelMedium, fontFamily = FontFamily.Monospace, color = SentinelColors.TextSecondary)
                Row(horizontalArrangement = Arrangement.spacedBy(SentinelSpacing.sm)) {
                    FilterChip(
                        selected = ruleMode == 0,
                        onClick = { ruleMode = 0 },
                        label = { Text("Tự chặn (${customDomains.size})", style = MaterialTheme.typography.labelMedium) },
                        colors = sentinelChipColors()
                    )
                    FilterChip(
                        selected = ruleMode == 1,
                        onClick = { ruleMode = 1 },
                        label = { Text("Whitelist cho phép (${allowedDomains.size})", style = MaterialTheme.typography.labelMedium) },
                        colors = sentinelChipColors()
                    )
                }

                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(SentinelSpacing.sm)
                ) {
                    OutlinedTextField(
                        value = domainInput,
                        onValueChange = { domainInput = it },
                        label = {
                            Text(
                                if (ruleMode == 0) "Tên miền cần chặn" else "Tên miền luôn cho phép",
                                style = MaterialTheme.typography.labelMedium
                            )
                        },
                        placeholder = { Text("example.com", style = MaterialTheme.typography.bodyMedium) },
                        singleLine = true,
                        shape = MaterialTheme.shapes.medium,
                        colors = glassTextFieldColors(if (ruleMode == 0) SentinelColors.SignalRed else SentinelColors.SignalEmerald),
                        modifier = Modifier.weight(1f)
                    )
                    Button(
                        onClick = {
                            if (domainInput.isNotBlank()) {
                                if (ruleMode == 0) {
                                    prefs.addCustomBlockedDomain(domainInput)
                                } else {
                                    prefs.addCustomAllowedDomain(domainInput)
                                }
                                customDomains = prefs.getCustomBlockedDomains().sorted()
                                allowedDomains = prefs.getCustomAllowedDomains().sorted()
                                domainInput = ""
                                DnsCache.clear()
                            }
                        },
                        shape = MaterialTheme.shapes.medium,
                        colors = ButtonDefaults.buttonColors(
                            containerColor = if (ruleMode == 0) SentinelColors.SignalRed else SentinelColors.SignalEmerald,
                            contentColor = if (ruleMode == 0) SentinelColors.BgCanvas else SentinelColors.OnSignalEmerald
                        ),
                        modifier = Modifier.heightIn(min = 48.dp)
                    ) {
                        Text("Thêm")
                    }
                }

                val activeRuleList = if (ruleMode == 0) customDomains else allowedDomains
                val ruleColor = if (ruleMode == 0) SentinelColors.SignalRed else SentinelColors.SignalEmerald
                if (activeRuleList.isNotEmpty()) {
                    FlowRow(
                        horizontalArrangement = Arrangement.spacedBy(SentinelSpacing.sm),
                        verticalArrangement = Arrangement.spacedBy(SentinelSpacing.xs)
                    ) {
                        activeRuleList.forEach { d ->
                            Row(
                                modifier = Modifier
                                    .clip(RoundedCornerShape(50))
                                    .background(ruleColor.copy(alpha = 0.16f))
                                    .clickable {
                                        if (ruleMode == 0) prefs.removeCustomBlockedDomain(d)
                                        else prefs.removeCustomAllowedDomain(d)
                                        customDomains = prefs.getCustomBlockedDomains().sorted()
                                        allowedDomains = prefs.getCustomAllowedDomains().sorted()
                                        DnsCache.clear()
                                    }
                                    .padding(horizontal = 10.dp, vertical = 6.dp),
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.spacedBy(4.dp)
                            ) {
                                Text(d, style = MaterialTheme.typography.labelMedium, color = ruleColor, fontFamily = FontFamily.Monospace)
                                Icon(Icons.Rounded.Close, contentDescription = "Xóa $d", tint = ruleColor, modifier = Modifier.size(14.dp))
                            }
                        }
                    }
                }
            }
        }

        // Live Packet Log Header & Search Glass Card
        item {
            LiquidGlassCard(
                modifier = Modifier.fillMaxWidth(),
                accentTint = SentinelColors.SignalBlue
            ) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Column {
                        Text(
                            text = "NHẬT KÝ GÓI TIN (${filteredLogs.size})",
                            style = MaterialTheme.typography.labelMedium,
                            fontFamily = FontFamily.Monospace,
                            color = SentinelColors.TextPrimary
                        )
                        Text(
                            text = if (firewallState.isPaused) "Đang tạm dừng cuộn nhật ký" else "Chạm nút Chặn/Mở trên từng dòng để tạo luật nhanh",
                            style = MaterialTheme.typography.labelMedium,
                            color = if (firewallState.isPaused) SentinelColors.SignalAmber else SentinelColors.TextSecondary
                        )
                    }
                    Row {
                        IconButton(
                            onClick = { FirewallState.setPaused(!firewallState.isPaused) },
                            modifier = Modifier.size(44.dp)
                        ) {
                            Icon(
                                imageVector = if (firewallState.isPaused) Icons.Rounded.PlayArrow else Icons.Rounded.Pause,
                                contentDescription = if (firewallState.isPaused) "Tiếp tục ghi nhật ký" else "Tạm dừng nhật ký",
                                tint = if (firewallState.isPaused) SentinelColors.SignalAmber else SentinelColors.SignalEmerald
                            )
                        }
                        IconButton(onClick = { FirewallState.clearLogs() }, modifier = Modifier.size(44.dp)) {
                            Icon(Icons.Rounded.DeleteOutline, contentDescription = "Xóa nhật ký DNS", tint = SentinelColors.TextSecondary)
                        }
                    }
                }

                OutlinedTextField(
                    value = logSearch,
                    onValueChange = { logSearch = it },
                    placeholder = { Text("Tìm domain hoặc lý do chặn...", style = MaterialTheme.typography.bodyMedium) },
                    leadingIcon = { Icon(Icons.Rounded.Search, contentDescription = null, tint = SentinelColors.TextSecondary, modifier = Modifier.size(18.dp)) },
                    trailingIcon = if (logSearch.isNotEmpty()) {
                        {
                            IconButton(onClick = { logSearch = "" }) {
                                Icon(Icons.Rounded.Close, contentDescription = "Xóa tìm kiếm", tint = SentinelColors.TextSecondary, modifier = Modifier.size(16.dp))
                            }
                        }
                    } else null,
                    singleLine = true,
                    shape = MaterialTheme.shapes.medium,
                    colors = glassTextFieldColors(SentinelColors.SignalBlue),
                    modifier = Modifier.fillMaxWidth()
                )

                FlowRow(
                    horizontalArrangement = Arrangement.spacedBy(SentinelSpacing.sm),
                    verticalArrangement = Arrangement.spacedBy(SentinelSpacing.xs)
                ) {
                    FilterChip(
                        selected = logFilter == 0,
                        onClick = { logFilter = 0 },
                        label = { Text("Tất cả", style = MaterialTheme.typography.labelMedium) },
                        colors = sentinelChipColors()
                    )
                    FilterChip(
                        selected = logFilter == 1,
                        onClick = { logFilter = 1 },
                        label = { Text("Đã chặn (${firewallState.blockedQueries})", style = MaterialTheme.typography.labelMedium) },
                        colors = sentinelChipColors()
                    )
                    FilterChip(
                        selected = logFilter == 2,
                        onClick = { logFilter = 2 },
                        label = { Text("Quảng cáo (${firewallState.blockedAds})", style = MaterialTheme.typography.labelMedium) },
                        colors = sentinelChipColors()
                    )
                    FilterChip(
                        selected = logFilter == 3,
                        onClick = { logFilter = 3 },
                        label = { Text("Cho phép", style = MaterialTheme.typography.labelMedium) },
                        colors = sentinelChipColors()
                    )
                }
            }
        }

        if (filteredLogs.isEmpty()) {
            item {
                LiquidGlassCard(modifier = Modifier.fillMaxWidth(), accentTint = SentinelColors.TextSecondary) {
                    Text(
                        text = if (firewallState.isRunning) "Chưa có truy vấn DNS nào khớp bộ lọc." else "Bật tường lửa Liquid Shield để bắt đầu ghi lưu lượng DNS.",
                        style = MaterialTheme.typography.bodyMedium,
                        color = SentinelColors.TextSecondary,
                        modifier = Modifier.padding(vertical = SentinelSpacing.sm)
                    )
                }
            }
        } else {
            items(filteredLogs, key = { it.id }) { log ->
                val domainColor = when {
                    log.blocked && log.category == BlockCategory.AD -> SentinelColors.SignalAmber
                    log.blocked -> SentinelColors.SignalRed
                    else -> SentinelColors.TextPrimary
                }
                val isCacheLog = !log.blocked && log.reason.contains("[CACHE]")
                val isStaleLog = !log.blocked && log.reason.contains("[STALE-CACHE]")
                val isBreakerLog = !log.blocked && log.reason.contains("[UDP (breaker)]")
                val isThrottledLog = !log.blocked && log.reason.contains("[THROTTLED]")
                val isDohLog = !log.blocked && log.reason.contains("[DoH]")
                val badgeColor = when {
                    log.blocked && log.category == BlockCategory.AD -> SentinelColors.SignalAmber
                    log.blocked -> SentinelColors.SignalRed
                    isBreakerLog || isThrottledLog || isStaleLog -> SentinelColors.SignalAmber
                    isDohLog -> SentinelColors.SignalBlue
                    isCacheLog -> SentinelColors.SignalEmerald
                    else -> SentinelColors.TextSecondary
                }
                val badgeText = when {
                    log.blocked && log.category == BlockCategory.AD -> "QC"
                    log.blocked -> "CHẶN"
                    isCacheLog -> "CACHE"
                    isStaleLog -> "STALE"
                    isBreakerLog -> "BREAKER"
                    isThrottledLog -> "LIMIT"
                    isDohLog -> "DoH"
                    else -> "UDP"
                }

                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .liquidGlassSurface(
                            shape = RoundedCornerShape(16.dp),
                            accentTint = badgeColor,
                            topAlpha = 0.11f,
                            bottomAlpha = 0.03f,
                            strongRim = false
                        )
                        .padding(horizontal = 12.dp, vertical = 10.dp),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Column(horizontalAlignment = Alignment.Start) {
                        Text(
                            text = log.timestamp,
                            style = MaterialTheme.typography.labelMedium,
                            color = SentinelColors.TextSecondary,
                            fontFamily = FontFamily.Monospace
                        )
                        Text(
                            text = log.qtype,
                            style = MaterialTheme.typography.labelMedium,
                            fontWeight = FontWeight.Bold,
                            color = SentinelColors.SignalBlue,
                            fontFamily = FontFamily.Monospace
                        )
                    }
                    Spacer(Modifier.width(10.dp))
                    Column(Modifier.weight(1f)) {
                        Text(
                            text = log.domain,
                            style = MaterialTheme.typography.labelMedium,
                            fontWeight = FontWeight.SemiBold,
                            fontFamily = FontFamily.Monospace,
                            color = domainColor,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis
                        )
                        Text(
                            text = log.reason,
                            style = MaterialTheme.typography.labelMedium,
                            color = SentinelColors.TextSecondary,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis
                        )
                    }
                    Spacer(Modifier.width(6.dp))
                    LiquidGlassPill(text = badgeText, color = badgeColor)
                    Spacer(Modifier.width(4.dp))
                    IconButton(
                        onClick = {
                            if (log.blocked) {
                                prefs.addCustomAllowedDomain(log.domain)
                                Toast.makeText(context, "Đã cho phép ${log.domain}", Toast.LENGTH_SHORT).show()
                            } else {
                                prefs.addCustomBlockedDomain(log.domain)
                                Toast.makeText(context, "Đã chặn ${log.domain}", Toast.LENGTH_SHORT).show()
                            }
                            customDomains = prefs.getCustomBlockedDomains().sorted()
                            allowedDomains = prefs.getCustomAllowedDomains().sorted()
                            DnsCache.clear()
                        },
                        modifier = Modifier.size(36.dp)
                    ) {
                        Icon(
                            imageVector = if (log.blocked) Icons.Rounded.CheckCircle else Icons.Rounded.Block,
                            contentDescription = if (log.blocked) "Cho phép ${log.domain}" else "Chặn ${log.domain}",
                            tint = if (log.blocked) SentinelColors.SignalEmerald else SentinelColors.TextSecondary,
                            modifier = Modifier.size(17.dp)
                        )
                    }
                }
            }
        }
    }
}

@Composable
private fun GlassSwitchRow(
    title: String,
    subtitle: String,
    checked: Boolean,
    accent: Color,
    onCheckedChange: (Boolean) -> Unit
) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .heightIn(min = 48.dp),
        horizontalArrangement = Arrangement.SpaceBetween,
        verticalAlignment = Alignment.CenterVertically
    ) {
        Column(Modifier.weight(1f)) {
            Text(
                text = title,
                style = MaterialTheme.typography.bodyMedium,
                fontWeight = FontWeight.SemiBold,
                color = if (checked) accent else SentinelColors.TextPrimary
            )
            Text(
                text = subtitle,
                style = MaterialTheme.typography.labelMedium,
                color = SentinelColors.TextSecondary,
                maxLines = 2,
                overflow = TextOverflow.Ellipsis
            )
        }
        Spacer(Modifier.width(SentinelSpacing.sm))
        Switch(
            checked = checked,
            onCheckedChange = onCheckedChange,
            colors = sentinelSwitchColors()
        )
    }
}

// ── TAB 2: LIQUID GLASS APPS AUDITOR & DEEP APK FORENSIC LAUNCHER ────────────
@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun AppsLedgerScreen(
    apps: List<AuditedApp>,
    isLoading: Boolean,
    includeSystem: Boolean,
    onToggleIncludeSystem: (Boolean) -> Unit,
    prefs: SentinelPrefs,
    onReloadVpn: () -> Unit,
    onDeepScanApp: (String) -> Unit,
    onRefresh: () -> Unit
) {
    val context = LocalContext.current
    var filterMode by rememberSaveable { mutableIntStateOf(0) }
    var searchQuery by rememberSaveable { mutableStateOf("") }
    var expandedPkg by rememberSaveable { mutableStateOf<String?>(null) }
    var bypassSet by remember { mutableStateOf(prefs.getVpnBypassPackages()) }

    val highCount = remember(apps) { apps.count { it.riskLevel == RiskLevel.HIGH || it.riskLevel == RiskLevel.CRITICAL } }
    val sideloadCount = remember(apps) { apps.count { it.isSideloaded } }
    val filtered = remember(apps, filterMode, searchQuery) {
        val base = when (filterMode) {
            1 -> apps.filter { it.riskLevel == RiskLevel.HIGH || it.riskLevel == RiskLevel.CRITICAL }
            2 -> apps.filter { it.isSideloaded }
            else -> apps
        }
        val q = searchQuery.trim().lowercase()
        if (q.isEmpty()) base else base.filter {
            it.appName.lowercase().contains(q) || it.packageName.lowercase().contains(q)
        }
    }

    LazyColumn(
        contentPadding = PaddingValues(horizontal = SentinelSpacing.lg, vertical = SentinelSpacing.md),
        verticalArrangement = Arrangement.spacedBy(SentinelSpacing.sm)
    ) {
        item {
            LiquidGlassCard(
                modifier = Modifier.fillMaxWidth(),
                accentTint = SentinelColors.SignalEmerald,
                strongRim = true
            ) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Column {
                        Text("Kiểm toán ứng dụng", style = MaterialTheme.typography.titleLarge, color = SentinelColors.TextPrimary)
                        Text(
                            text = "${apps.size} ứng dụng • $highCount rủi ro cao • $sideloadCount cài ngoài",
                            style = MaterialTheme.typography.labelMedium,
                            color = SentinelColors.TextSecondary
                        )
                    }
                    IconButton(onClick = onRefresh, modifier = Modifier.size(48.dp)) {
                        Icon(Icons.Rounded.Refresh, contentDescription = "Quét lại ứng dụng", tint = SentinelColors.SignalEmerald)
                    }
                }

                OutlinedTextField(
                    value = searchQuery,
                    onValueChange = { searchQuery = it },
                    placeholder = { Text("Tìm tên ứng dụng hoặc package...", style = MaterialTheme.typography.bodyMedium) },
                    leadingIcon = { Icon(Icons.Rounded.Search, contentDescription = null, tint = SentinelColors.TextSecondary, modifier = Modifier.size(18.dp)) },
                    trailingIcon = if (searchQuery.isNotEmpty()) {
                        {
                            IconButton(onClick = { searchQuery = "" }) {
                                Icon(Icons.Rounded.Close, contentDescription = "Xóa", tint = SentinelColors.TextSecondary, modifier = Modifier.size(16.dp))
                            }
                        }
                    } else null,
                    singleLine = true,
                    shape = MaterialTheme.shapes.medium,
                    colors = glassTextFieldColors(SentinelColors.SignalEmerald),
                    modifier = Modifier.fillMaxWidth()
                )

                FlowRow(
                    horizontalArrangement = Arrangement.spacedBy(SentinelSpacing.sm),
                    verticalArrangement = Arrangement.spacedBy(SentinelSpacing.xs)
                ) {
                    FilterChip(
                        selected = filterMode == 0,
                        onClick = { filterMode = 0 },
                        label = { Text("Tất cả (${apps.size})", style = MaterialTheme.typography.labelMedium) },
                        colors = sentinelChipColors()
                    )
                    FilterChip(
                        selected = filterMode == 1,
                        onClick = { filterMode = 1 },
                        label = { Text("Rủi ro ($highCount)", style = MaterialTheme.typography.labelMedium) },
                        colors = sentinelChipColors()
                    )
                    FilterChip(
                        selected = filterMode == 2,
                        onClick = { filterMode = 2 },
                        label = { Text("Sideload ($sideloadCount)", style = MaterialTheme.typography.labelMedium) },
                        colors = sentinelChipColors()
                    )
                    FilterChip(
                        selected = includeSystem,
                        onClick = { onToggleIncludeSystem(!includeSystem) },
                        label = { Text("Kèm app hệ thống", style = MaterialTheme.typography.labelMedium) },
                        colors = sentinelChipColors()
                    )
                }
            }
        }

        if (isLoading) {
            item {
                Box(Modifier.fillMaxWidth().padding(32.dp), contentAlignment = Alignment.Center) {
                    CircularProgressIndicator(color = SentinelColors.SignalEmerald)
                }
            }
        } else if (filtered.isEmpty()) {
            item {
                LiquidGlassCard(modifier = Modifier.fillMaxWidth(), accentTint = SentinelColors.TextSecondary) {
                    Text(
                        text = "Không có ứng dụng nào khớp bộ lọc.",
                        style = MaterialTheme.typography.bodyMedium,
                        color = SentinelColors.TextSecondary
                    )
                }
            }
        } else {
            items(filtered, key = { it.packageName }) { app ->
                val color = riskColor(app.riskLevel)
                val expanded = expandedPkg == app.packageName
                val isBypassed = app.packageName in bypassSet

                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .liquidGlassSurface(
                            shape = RoundedCornerShape(18.dp),
                            accentTint = color,
                            topAlpha = if (expanded) 0.17f else 0.12f,
                            bottomAlpha = 0.04f,
                            strongRim = expanded
                        )
                        .clickable { expandedPkg = if (expanded) null else app.packageName }
                        .padding(horizontal = 14.dp, vertical = 12.dp)
                ) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Box(
                            modifier = Modifier
                                .width(4.dp)
                                .height(38.dp)
                                .clip(MaterialTheme.shapes.extraSmall)
                                .background(color)
                        )
                        Spacer(Modifier.width(SentinelSpacing.md))
                        Column(Modifier.weight(1f)) {
                            Text(
                                text = app.appName,
                                style = MaterialTheme.typography.bodyMedium,
                                fontWeight = FontWeight.SemiBold,
                                color = SentinelColors.TextPrimary,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis
                            )
                            Text(
                                text = "${app.riskLevel.label} • ${app.installer} • API ${app.targetSdk}",
                                style = MaterialTheme.typography.labelMedium,
                                color = SentinelColors.TextSecondary,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis
                            )
                        }
                        if (isBypassed) {
                            LiquidGlassPill(text = "BYPASS", color = SentinelColors.SignalAmber)
                            Spacer(Modifier.width(6.dp))
                        }
                        LiquidGlassPill(text = "${app.riskScore}", color = color)
                        Icon(
                            imageVector = if (expanded) Icons.Rounded.ExpandLess else Icons.Rounded.ExpandMore,
                            contentDescription = if (expanded) "Thu gọn" else "Mở rộng",
                            tint = SentinelColors.TextSecondary,
                            modifier = Modifier.padding(start = 4.dp).size(20.dp)
                        )
                    }

                    AnimatedVisibility(visible = expanded) {
                        Column(
                            modifier = Modifier
                                .fillMaxWidth()
                                .padding(top = SentinelSpacing.md),
                            verticalArrangement = Arrangement.spacedBy(8.dp)
                        ) {
                            HorizontalDivider(color = SentinelColors.GlassRimSoft)
                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                horizontalArrangement = Arrangement.SpaceBetween,
                                verticalAlignment = Alignment.CenterVertically
                            ) {
                                Text(
                                    text = "${app.packageName} (v${app.versionName})",
                                    style = MaterialTheme.typography.labelMedium,
                                    fontFamily = FontFamily.Monospace,
                                    color = SentinelColors.SignalBlue,
                                    modifier = Modifier.weight(1f)
                                )
                                FilterChip(
                                    selected = isBypassed,
                                    onClick = {
                                        prefs.setVpnBypassPackage(app.packageName, !isBypassed)
                                        bypassSet = prefs.getVpnBypassPackages()
                                        onReloadVpn()
                                    },
                                    label = { Text("Bỏ qua VPN", style = MaterialTheme.typography.labelMedium) },
                                    colors = sentinelChipColors()
                                )
                            }

                            app.reasons.forEach { reason ->
                                Text("• $reason", style = MaterialTheme.typography.bodyMedium, color = SentinelColors.SignalAmber)
                            }
                            if (app.riskyPermissions.isNotEmpty()) {
                                Text(
                                    text = "Quyền nhạy cảm: ${app.riskyPermissions.joinToString(", ")}",
                                    style = MaterialTheme.typography.labelMedium,
                                    color = SentinelColors.TextPrimary
                                )
                            }
                            Row(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .clickable { copyText(context, "APK SHA-256", app.apkSha256) }
                                    .padding(vertical = 2.dp),
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.SpaceBetween
                            ) {
                                Text(
                                    text = "APK SHA-256: ${app.apkSha256.take(22)}...",
                                    style = MaterialTheme.typography.labelMedium,
                                    fontFamily = FontFamily.Monospace,
                                    color = SentinelColors.TextSecondary
                                )
                                Icon(Icons.Rounded.ContentCopy, contentDescription = "Sao chép SHA-256", tint = SentinelColors.TextSecondary, modifier = Modifier.size(16.dp))
                            }
                            Row(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .clickable { copyText(context, "Cert SHA-256", app.certSha256) }
                                    .padding(vertical = 2.dp),
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.SpaceBetween
                            ) {
                                Text(
                                    text = "Cert SHA-256: ${app.certSha256.take(22)}...",
                                    style = MaterialTheme.typography.labelMedium,
                                    fontFamily = FontFamily.Monospace,
                                    color = SentinelColors.TextSecondary
                                )
                                Icon(Icons.Rounded.ContentCopy, contentDescription = "Sao chép Cert SHA-256", tint = SentinelColors.TextSecondary, modifier = Modifier.size(16.dp))
                            }

                            // Deep APK Forensic Scan Button
                            Button(
                                onClick = { onDeepScanApp(app.packageName) },
                                shape = MaterialTheme.shapes.medium,
                                colors = ButtonDefaults.buttonColors(
                                    containerColor = SentinelColors.SignalBlue,
                                    contentColor = SentinelColors.BgCanvas
                                ),
                                modifier = Modifier.fillMaxWidth().heightIn(min = 44.dp)
                            ) {
                                Icon(Icons.Rounded.BugReport, contentDescription = null, modifier = Modifier.size(17.dp))
                                Spacer(Modifier.width(6.dp))
                                Text("Quét sâu mã nguồn APK (.dex / .so / IOC)", style = MaterialTheme.typography.labelMedium, fontWeight = FontWeight.SemiBold)
                            }

                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                horizontalArrangement = Arrangement.spacedBy(SentinelSpacing.sm)
                            ) {
                                OutlinedButton(
                                    onClick = { openAppSettings(context, app.packageName) },
                                    shape = MaterialTheme.shapes.medium,
                                    modifier = Modifier.weight(1f).heightIn(min = 44.dp)
                                ) {
                                    Icon(Icons.Rounded.Settings, contentDescription = null, modifier = Modifier.size(16.dp))
                                    Spacer(Modifier.width(6.dp))
                                    Text("Cài đặt app", style = MaterialTheme.typography.labelMedium)
                                }
                                if (!app.isSystem) {
                                    Button(
                                        onClick = { promptUninstallApp(context, app.packageName) },
                                        shape = MaterialTheme.shapes.medium,
                                        colors = ButtonDefaults.buttonColors(
                                            containerColor = SentinelColors.SignalRed,
                                            contentColor = SentinelColors.BgCanvas
                                        ),
                                        modifier = Modifier.weight(1f).heightIn(min = 44.dp)
                                    ) {
                                        Icon(Icons.Rounded.DeleteForever, contentDescription = null, modifier = Modifier.size(16.dp))
                                        Spacer(Modifier.width(6.dp))
                                        Text("Gỡ cài đặt", style = MaterialTheme.typography.labelMedium)
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}

// ── TAB 3: LIQUID GLASS APK FORENSIC SCANNER WORKBENCH ───────────────────────
@Composable
private fun ScannerWorkbenchScreen(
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
    aiQaAnswer: Pair<String, String>?,
    isAskingAi: Boolean,
    onAskAiQuestion: (String) -> Unit,
    onPickFile: () -> Unit,
    onCheckVt: () -> Unit,
    onAnalyzeWithAi: () -> Unit,
    onExecuteAgentAction: (AgentAction) -> Unit
) {
    val context = LocalContext.current

    LazyColumn(
        contentPadding = PaddingValues(horizontal = SentinelSpacing.lg, vertical = SentinelSpacing.md),
        verticalArrangement = Arrangement.spacedBy(SentinelSpacing.md)
    ) {
        item {
            LiquidGlassCard(
                modifier = Modifier.fillMaxWidth(),
                accentTint = SentinelColors.SignalEmerald,
                strongRim = true
            ) {
                Text("Phân tích tĩnh APK & Archive", style = MaterialTheme.typography.titleLarge, color = SentinelColors.TextPrimary)
                Text(
                    text = "Soi cấu trúc DEX/SO, phát hiện Packer (Jiagu/SecNeo/Legu), $iocRuleCount luật YARA IOC, OWASP MASTG v2 và Bloom Hash O(k).",
                    style = MaterialTheme.typography.bodyMedium,
                    color = SentinelColors.TextSecondary
                )

                Box(
                    modifier = Modifier
                        .fillMaxWidth()
                        .liquidGlassSurface(
                            shape = RoundedCornerShape(20.dp),
                            accentTint = SentinelColors.SignalEmerald,
                            topAlpha = 0.20f,
                            bottomAlpha = 0.06f,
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
                            modifier = Modifier.size(30.dp)
                        )
                        Text(
                            text = if (isScanning) "Đang quét laser & giải phẫu nhị phân..." else "Chọn file .apk hoặc archive",
                            style = MaterialTheme.typography.titleMedium,
                            color = SentinelColors.TextPrimary
                        )
                        Text(
                            text = "Hoặc chọn 'Quét sâu mã nguồn APK' từ tab Ứng dụng",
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
                    OutlinedButton(
                        onClick = onUpdateIocRules,
                        enabled = !isUpdatingIoc,
                        shape = MaterialTheme.shapes.medium,
                        modifier = Modifier.weight(1f).heightIn(min = 44.dp)
                    ) {
                        if (isUpdatingIoc) {
                            CircularProgressIndicator(modifier = Modifier.size(15.dp), strokeWidth = 2.dp, color = SentinelColors.SignalEmerald)
                        } else {
                            Icon(Icons.Rounded.CloudDownload, contentDescription = null, modifier = Modifier.size(16.dp))
                        }
                        Spacer(Modifier.width(6.dp))
                        Text(if (isUpdatingIoc) "Đang tải" else "Đồng bộ IOC", style = MaterialTheme.typography.labelMedium)
                    }
                    OutlinedButton(
                        onClick = onUpdateBloomDb,
                        enabled = !isUpdatingBloom,
                        shape = MaterialTheme.shapes.medium,
                        modifier = Modifier.weight(1f).heightIn(min = 44.dp)
                    ) {
                        if (isUpdatingBloom) {
                            CircularProgressIndicator(modifier = Modifier.size(15.dp), strokeWidth = 2.dp, color = SentinelColors.SignalBlue)
                        } else {
                            Icon(Icons.Rounded.Security, contentDescription = null, modifier = Modifier.size(16.dp))
                        }
                        Spacer(Modifier.width(6.dp))
                        Text(if (isUpdatingBloom) "Đang tải" else "Tải Bloom DB", style = MaterialTheme.typography.labelMedium)
                    }
                }
                iocStatusMsg?.let { msg ->
                    Text(msg, style = MaterialTheme.typography.labelMedium, color = SentinelColors.SignalBlue)
                }
                bloomStatusMsg?.let { msg ->
                    Text(msg, style = MaterialTheme.typography.labelMedium, color = SentinelColors.SignalEmerald)
                }
            }
        }

        if (isScanning) {
            item {
                Box(Modifier.fillMaxWidth().padding(SentinelSpacing.xl), contentAlignment = Alignment.Center) {
                    CircularProgressIndicator(color = SentinelColors.SignalEmerald)
                }
            }
        } else if (result != null) {
            val color = riskColor(result.riskLevel)

            // Verdict & Entropy Glass Card
            item {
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
                                    (if (result.dexCount > 0) " • ${result.dexCount} DEX" else ""),
                                style = MaterialTheme.typography.labelMedium,
                                color = color
                            )
                        }
                        Spacer(Modifier.width(8.dp))
                        LiquidGlassPill(text = "${result.riskScore}/100", color = color)
                    }

                    result.signatureHit?.let { hit ->
                        Box(
                            modifier = Modifier
                                .fillMaxWidth()
                                .liquidGlassSurface(
                                    shape = MaterialTheme.shapes.medium,
                                    accentTint = SentinelColors.SignalRed,
                                    strongRim = true
                                )
                                .padding(SentinelSpacing.md)
                        ) {
                            Text(
                                text = "PHÁT HIỆN CHỮ KÝ MÃ ĐỘC: $hit",
                                style = MaterialTheme.typography.bodyMedium,
                                fontWeight = FontWeight.Bold,
                                color = SentinelColors.SignalRed
                            )
                        }
                    }

                    result.packerDetected?.let { packer ->
                        Box(
                            modifier = Modifier
                                .fillMaxWidth()
                                .liquidGlassSurface(
                                    shape = MaterialTheme.shapes.medium,
                                    accentTint = SentinelColors.SignalAmber,
                                    strongRim = true
                                )
                                .padding(SentinelSpacing.md)
                        ) {
                            Text(
                                text = "PHÁT HIỆN TRÌNH ĐÓNG GÓI MÃ: $packer",
                                style = MaterialTheme.typography.bodyMedium,
                                fontWeight = FontWeight.SemiBold,
                                color = SentinelColors.SignalAmber
                            )
                        }
                    }

                    EntropyGauge(entropy = result.entropy)
                }
            }

            // Binary Structure, Manifest Forensics & Hashes Glass Card
            item {
                LiquidGlassCard(
                    modifier = Modifier.fillMaxWidth(),
                    accentTint = SentinelColors.SignalBlue
                ) {
                    Text("CẤU TRÚC NHỊ PHÂN & CHỮ KÝ BĂM", style = MaterialTheme.typography.labelMedium, fontFamily = FontFamily.Monospace, color = SentinelColors.SignalBlue)
                    if (result.packageName != null) {
                        KeyValueMonoRow("Package", "${result.packageName} (${result.versionName})")
                    }
                    if (result.nativeLibs.isNotEmpty()) {
                        KeyValueMonoRow("Thư viện Native (.so)", result.nativeLibs.take(10).joinToString(", "))
                    }
                    if (result.manifestFlags.isNotEmpty()) {
                        HorizontalDivider(color = SentinelColors.GlassRimSoft)
                        result.manifestFlags.forEach { flag ->
                            val flagColor = when {
                                flag.startsWith("Rủi ro") || flag.startsWith("Cảnh báo") -> SentinelColors.SignalAmber
                                flag.contains("hợp lệ") -> SentinelColors.SignalEmerald
                                else -> SentinelColors.TextSecondary
                            }
                            Text("• $flag", style = MaterialTheme.typography.labelMedium, color = flagColor)
                        }
                    }
                    HorizontalDivider(color = SentinelColors.GlassRimSoft)
                    KeyValueMonoRow("MD5", result.md5)
                    KeyValueMonoRow("SHA-1", result.sha1)
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .clickable { copyText(context, "SHA-256", result.sha256) }
                            .padding(vertical = 4.dp),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Column(Modifier.weight(1f)) {
                            Text("SHA-256 (chạm để chép)", style = MaterialTheme.typography.labelMedium, color = SentinelColors.TextSecondary)
                            Text(result.sha256, style = MaterialTheme.typography.labelMedium, fontFamily = FontFamily.Monospace, color = SentinelColors.TextPrimary)
                        }
                        Icon(Icons.Rounded.ContentCopy, contentDescription = "Sao chép SHA-256", tint = SentinelColors.SignalBlue, modifier = Modifier.size(18.dp))
                    }

                    OutlinedButton(
                        onClick = onCheckVt,
                        enabled = !isCheckingVt,
                        shape = MaterialTheme.shapes.medium,
                        modifier = Modifier.fillMaxWidth().heightIn(min = 46.dp)
                    ) {
                        Icon(Icons.Rounded.Security, contentDescription = null, modifier = Modifier.size(18.dp))
                        Spacer(Modifier.width(8.dp))
                        Text(if (isCheckingVt) "Đang tra VirusTotal..." else "Tra hash trên VirusTotal API")
                    }

                    result.virusTotalSummary?.let { summary ->
                        Text(summary, style = MaterialTheme.typography.bodyMedium, color = SentinelColors.SignalBlue)
                    }
                }
            }

            // AI Agent File Reasoning
            item {
                AiAgentSection(
                    report = agentReport,
                    steps = agentSteps,
                    isRunning = isAgentRunning,
                    aiQaAnswer = aiQaAnswer,
                    isAskingAi = isAskingAi,
                    onAskAiQuestion = onAskAiQuestion,
                    buttonLabel = "Nhờ AI Agent 2.0 giám định sâu file này",
                    onRun = onAnalyzeWithAi,
                    onAction = onExecuteAgentAction
                )
            }

            if (result.suspiciousEntries.isNotEmpty() || result.iocFindings.isNotEmpty()) {
                item {
                    LiquidGlassCard(
                        modifier = Modifier.fillMaxWidth(),
                        accentTint = SentinelColors.SignalAmber
                    ) {
                        Text(
                            "DẤU HIỆU IOC & PAYLOAD PHÁT HIỆN (${result.suspiciousEntries.size + result.iocFindings.size})",
                            style = MaterialTheme.typography.labelMedium,
                            fontFamily = FontFamily.Monospace,
                            color = SentinelColors.SignalAmber
                        )
                        result.suspiciousEntries.forEach {
                            Text("• $it", style = MaterialTheme.typography.bodyMedium, color = SentinelColors.SignalRed)
                        }
                        result.iocFindings.forEach {
                            Text("• $it", style = MaterialTheme.typography.bodyMedium, color = SentinelColors.TextPrimary)
                        }
                    }
                }
            }

            if (result.owaspFindings.isNotEmpty()) {
                item {
                    LiquidGlassCard(
                        modifier = Modifier.fillMaxWidth(),
                        accentTint = SentinelColors.SignalBlue
                    ) {
                        Text(
                            "OWASP MASTG V2.0.0 (${result.owaspFindings.size})",
                            style = MaterialTheme.typography.labelMedium,
                            fontFamily = FontFamily.Monospace,
                            color = SentinelColors.SignalBlue
                        )
                        result.owaspFindings.forEach { f ->
                            Text("• $f", style = MaterialTheme.typography.bodyMedium, color = SentinelColors.TextPrimary)
                        }
                    }
                }
            }

            if (result.declaredPermissions.isNotEmpty()) {
                item {
                    LiquidGlassCard(
                        modifier = Modifier.fillMaxWidth(),
                        accentTint = SentinelColors.TextSecondary
                    ) {
                        Text(
                            "QUYỀN KHAI BÁO (${result.declaredPermissions.size})",
                            style = MaterialTheme.typography.labelMedium,
                            fontFamily = FontFamily.Monospace,
                            color = SentinelColors.TextSecondary
                        )
                        result.declaredPermissions.take(30).forEach { p ->
                            Text(
                                text = p.removePrefix("android.permission."),
                                style = MaterialTheme.typography.labelMedium,
                                fontFamily = FontFamily.Monospace,
                                color = SentinelColors.TextSecondary
                            )
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun EntropyGauge(entropy: Double) {
    val ratio by animateFloatAsState(
        targetValue = (entropy / 8.0).toFloat().coerceIn(0f, 1f),
        animationSpec = tween(300),
        label = "entropy_meter"
    )
    val isHighEntropy = entropy > 7.65
    val pulseTransition = rememberInfiniteTransition(label = "entropy_pulse")
    val pulseAlpha by pulseTransition.animateFloat(
        initialValue = 0.72f,
        targetValue = 1.0f,
        animationSpec = infiniteRepeatable(
            animation = tween(durationMillis = 900),
            repeatMode = RepeatMode.Reverse
        ),
        label = "entropy_alpha"
    )
    val baseColor = if (isHighEntropy) SentinelColors.SignalAmber else SentinelColors.SignalEmerald
    val barColor = if (isHighEntropy) baseColor.copy(alpha = pulseAlpha) else baseColor

    Column(verticalArrangement = Arrangement.spacedBy(SentinelSpacing.xs)) {
        Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
            Text("Shannon Entropy", style = MaterialTheme.typography.labelMedium, color = SentinelColors.TextSecondary)
            Text(
                text = "${"%.2f".format(entropy)} / 8.00${if (isHighEntropy) " (Nghi nén/mã hóa)" else ""}",
                style = MaterialTheme.typography.labelMedium,
                fontFamily = FontFamily.Monospace,
                color = barColor
            )
        }
        Canvas(
            modifier = Modifier
                .fillMaxWidth()
                .height(10.dp)
        ) {
            drawRoundRect(
                color = SentinelColors.GlassRimSoft,
                size = size,
                cornerRadius = CornerRadius(4.dp.toPx(), 4.dp.toPx())
            )
            drawRoundRect(
                color = barColor,
                size = Size(size.width * ratio, size.height),
                cornerRadius = CornerRadius(4.dp.toPx(), 4.dp.toPx())
            )
            val thresholdX = size.width * (7.65f / 8.0f)
            drawLine(
                color = SentinelColors.SignalRed,
                start = Offset(thresholdX, 0f),
                end = Offset(thresholdX, size.height),
                strokeWidth = 2.dp.toPx()
            )
        }
    }
}

@Composable
private fun KeyValueMonoRow(label: String, value: String) {
    Column {
        Text(label, style = MaterialTheme.typography.labelMedium, color = SentinelColors.TextSecondary)
        Text(value, style = MaterialTheme.typography.bodyMedium, fontFamily = FontFamily.Monospace, color = SentinelColors.SignalBlue)
    }
}

// ── TAB 4: LIQUID GLASS SYSTEM POSTURE & ENGINE SETTINGS ─────────────────────
@Composable
private fun SystemChecklistScreen(
    report: PostureReport,
    prefs: SentinelPrefs,
    onRefresh: () -> Unit
) {
    var apiKey by remember { mutableStateOf(prefs.virusTotalApiKey) }
    var showKey by remember { mutableStateOf(false) }
    var savedMsg by remember { mutableStateOf(false) }

    LazyColumn(
        contentPadding = PaddingValues(horizontal = SentinelSpacing.lg, vertical = SentinelSpacing.md),
        verticalArrangement = Arrangement.spacedBy(SentinelSpacing.md)
    ) {
        item {
            LiquidGlassCard(
                modifier = Modifier.fillMaxWidth(),
                accentTint = if (report.score >= 80) SentinelColors.SignalEmerald else SentinelColors.SignalAmber,
                strongRim = true
            ) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Column {
                        Text("Hệ thống & Tư thế bảo mật", style = MaterialTheme.typography.titleLarge, color = SentinelColors.TextPrimary)
                        Text(
                            text = "Điểm tư thế 11 lớp: ${report.score}/100",
                            style = MaterialTheme.typography.labelMedium,
                            fontFamily = FontFamily.Monospace,
                            color = SentinelColors.SignalEmerald
                        )
                    }
                    IconButton(onClick = onRefresh, modifier = Modifier.size(48.dp)) {
                        Icon(Icons.Rounded.Refresh, contentDescription = "Kiểm tra lại", tint = SentinelColors.SignalEmerald)
                    }
                }

                report.checks.forEachIndexed { idx, item ->
                    if (idx > 0) {
                        HorizontalDivider(color = SentinelColors.GlassRimSoft)
                    }
                    val color = if (item.passed) SentinelColors.SignalEmerald else SentinelColors.SignalAmber
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(vertical = 6.dp),
                        verticalAlignment = Alignment.Top
                    ) {
                        Icon(
                            imageVector = if (item.passed) Icons.Rounded.Check else Icons.Rounded.WarningAmber,
                            contentDescription = if (item.passed) "Đạt" else "Cảnh báo",
                            tint = color,
                            modifier = Modifier.size(18.dp).padding(top = 2.dp)
                        )
                        Spacer(Modifier.width(SentinelSpacing.sm))
                        Column(Modifier.weight(1f)) {
                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                horizontalArrangement = Arrangement.SpaceBetween
                            ) {
                                Text(item.title, style = MaterialTheme.typography.bodyMedium, fontWeight = FontWeight.SemiBold, color = SentinelColors.TextPrimary, modifier = Modifier.weight(1f))
                                Spacer(Modifier.width(6.dp))
                                Text(item.status, style = MaterialTheme.typography.labelMedium, color = color, fontFamily = FontFamily.Monospace)
                            }
                            Spacer(Modifier.height(2.dp))
                            Text(item.detail, style = MaterialTheme.typography.labelMedium, color = SentinelColors.TextSecondary)
                        }
                    }
                }
            }
        }

        item {
            GeminiConfigSection(prefs = prefs)
        }

        item {
            LiquidGlassCard(
                modifier = Modifier.fillMaxWidth(),
                accentTint = SentinelColors.SignalEmerald
            ) {
                Text("CẤU HÌNH VIRUSTOTAL API", style = MaterialTheme.typography.labelMedium, fontFamily = FontFamily.Monospace, color = SentinelColors.SignalEmerald)
                OutlinedTextField(
                    value = apiKey,
                    onValueChange = {
                        apiKey = it
                        savedMsg = false
                    },
                    label = { Text("VirusTotal API Key (tùy chọn)", style = MaterialTheme.typography.labelMedium) },
                    singleLine = true,
                    visualTransformation = if (showKey) VisualTransformation.None else PasswordVisualTransformation(),
                    trailingIcon = {
                        IconButton(onClick = { showKey = !showKey }) {
                            Icon(
                                imageVector = if (showKey) Icons.Rounded.VisibilityOff else Icons.Rounded.Visibility,
                                contentDescription = if (showKey) "Ẩn API Key" else "Hiện API Key",
                                tint = SentinelColors.TextSecondary
                            )
                        }
                    },
                    shape = MaterialTheme.shapes.medium,
                    colors = glassTextFieldColors(SentinelColors.SignalEmerald),
                    modifier = Modifier.fillMaxWidth()
                )
                Button(
                    onClick = {
                        prefs.virusTotalApiKey = apiKey
                        savedMsg = true
                    },
                    shape = MaterialTheme.shapes.medium,
                    modifier = Modifier.fillMaxWidth().heightIn(min = 46.dp)
                ) {
                    Text("Lưu VirusTotal API Key cục bộ")
                }
                if (savedMsg) {
                    Text("Đã lưu khóa an toàn trên thiết bị.", style = MaterialTheme.typography.labelMedium, color = SentinelColors.SignalEmerald)
                }
            }
        }

        item {
            RemoteIocConfigSection(prefs = prefs)
        }

        item {
            AppUpdateSection()
        }
    }
}

// ── AI SECURITY AGENT 2.0 (MITRE ATT&CK + INTERACTIVE Q&A) ───────────────────
@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun AiAgentSection(
    report: AgentReport?,
    steps: List<AgentStep>,
    isRunning: Boolean,
    aiQaAnswer: Pair<String, String>?,
    isAskingAi: Boolean,
    onAskAiQuestion: (String) -> Unit,
    buttonLabel: String,
    onRun: () -> Unit,
    onAction: (AgentAction) -> Unit
) {
    var questionText by rememberSaveable { mutableStateOf("") }

    Column(
        modifier = Modifier
            .fillMaxWidth()
            .liquidGlassSurface(
                shape = RoundedCornerShape(24.dp),
                accentTint = SentinelColors.SignalBlue,
                topAlpha = 0.17f,
                bottomAlpha = 0.05f,
                strongRim = true
            )
            .glassShimmer(active = isRunning || isAskingAi, durationMs = 2200, intensity = 0.12f)
            .animateContentSize(animationSpec = tween(durationMillis = 260))
            .padding(SentinelSpacing.lg),
        verticalArrangement = Arrangement.spacedBy(SentinelSpacing.sm)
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
                Icon(
                    imageVector = Icons.Rounded.AutoAwesome,
                    contentDescription = null,
                    tint = SentinelColors.SignalBlue,
                    modifier = Modifier.size(18.dp)
                )
                Text(
                    text = "AI SECURITY AGENT 2.0",
                    style = MaterialTheme.typography.labelMedium,
                    fontWeight = FontWeight.Bold,
                    color = SentinelColors.SignalBlue,
                    fontFamily = FontFamily.Monospace
                )
            }
            if (report != null) {
                LiquidGlassPill(text = report.engineMode, color = SentinelColors.SignalBlue)
            }
        }

        OutlinedButton(
            onClick = onRun,
            enabled = !isRunning,
            shape = MaterialTheme.shapes.medium,
            modifier = Modifier
                .fillMaxWidth()
                .heightIn(min = 48.dp)
        ) {
            if (isRunning) {
                CircularProgressIndicator(
                    modifier = Modifier.size(16.dp),
                    strokeWidth = 2.dp,
                    color = SentinelColors.SignalBlue
                )
            } else {
                Icon(Icons.Rounded.AutoAwesome, contentDescription = null, modifier = Modifier.size(18.dp))
            }
            Spacer(Modifier.width(8.dp))
            Text(
                text = if (isRunning) "Agent đang đối chiếu đa tầng & MITRE..." else buttonLabel,
                style = MaterialTheme.typography.bodyMedium,
                fontWeight = FontWeight.SemiBold
            )
        }

        if (steps.isNotEmpty() && (isRunning || report != null)) {
            Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
                steps.forEach { step ->
                    val dotColor = when (step.state) {
                        AgentStepState.DONE -> SentinelColors.SignalEmerald
                        AgentStepState.WARN -> SentinelColors.SignalAmber
                        AgentStepState.RUNNING -> SentinelColors.SignalBlue
                        AgentStepState.PENDING -> SentinelColors.DividerHairline
                    }
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        Box(
                            modifier = Modifier
                                .size(6.dp)
                                .clip(CircleShape)
                                .background(dotColor)
                        )
                        Text(
                            text = "${step.title}: ${step.detail}",
                            style = MaterialTheme.typography.labelMedium,
                            color = if (step.state == AgentStepState.RUNNING) SentinelColors.TextPrimary else SentinelColors.TextSecondary,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis
                        )
                    }
                }
            }
        }

        if (report != null) {
            val verdictColor = riskColor(report.threatLevel)
            HorizontalDivider(color = SentinelColors.GlassRimSoft)
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Text(
                    text = report.headline,
                    style = MaterialTheme.typography.bodyMedium,
                    fontWeight = FontWeight.SemiBold,
                    color = verdictColor,
                    modifier = Modifier.weight(1f)
                )
                Spacer(Modifier.width(8.dp))
                Text(
                    text = report.timestamp,
                    style = MaterialTheme.typography.labelMedium,
                    fontFamily = FontFamily.Monospace,
                    color = SentinelColors.TextSecondary
                )
            }

            if (report.mitreTechniques.isNotEmpty()) {
                FlowRow(
                    horizontalArrangement = Arrangement.spacedBy(6.dp),
                    verticalArrangement = Arrangement.spacedBy(6.dp)
                ) {
                    report.mitreTechniques.forEach { tag ->
                        LiquidGlassPill(text = tag, color = SentinelColors.SignalAmber)
                    }
                }
            }

            Text(
                text = report.summary,
                style = MaterialTheme.typography.bodyMedium,
                color = SentinelColors.TextPrimary
            )
            if (report.correlations.isNotEmpty()) {
                Column(verticalArrangement = Arrangement.spacedBy(2.dp)) {
                    report.correlations.forEach { line ->
                        Text(
                            text = "• $line",
                            style = MaterialTheme.typography.labelMedium,
                            color = SentinelColors.TextSecondary
                        )
                    }
                }
            }
            if (report.actions.isNotEmpty()) {
                FlowRow(
                    horizontalArrangement = Arrangement.spacedBy(SentinelSpacing.sm),
                    verticalArrangement = Arrangement.spacedBy(SentinelSpacing.xs)
                ) {
                    report.actions.forEach { action ->
                        FilterChip(
                            selected = false,
                            onClick = { onAction(action) },
                            label = { Text(action.label, style = MaterialTheme.typography.labelMedium) },
                            colors = sentinelChipColors()
                        )
                    }
                }
            }
        }

        // Interactive AI Security Q&A Bar
        HorizontalDivider(color = SentinelColors.GlassRimSoft)
        Text(
            text = "Hỏi nhanh AI Chuyên gia (hoạt động cả Online & Offline):",
            style = MaterialTheme.typography.labelMedium,
            color = SentinelColors.TextSecondary
        )
        FlowRow(
            horizontalArrangement = Arrangement.spacedBy(6.dp),
            verticalArrangement = Arrangement.spacedBy(4.dp)
        ) {
            listOf(
                "Kiểm tra nguy cơ lộ OTP ngân hàng?",
                "Tối ưu chặn quảng cáo & DoH?",
                "Đánh giá rủi ro cao nhất trên máy?"
            ).forEach { quickPrompt ->
                FilterChip(
                    selected = false,
                    onClick = {
                        questionText = quickPrompt
                        onAskAiQuestion(quickPrompt)
                    },
                    label = { Text(quickPrompt, style = MaterialTheme.typography.labelMedium) },
                    colors = sentinelChipColors()
                )
            }
        }
        Row(
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(SentinelSpacing.xs)
        ) {
            OutlinedTextField(
                value = questionText,
                onValueChange = { questionText = it },
                placeholder = { Text("Hỏi về app nghi ngờ, domain DNS, file APK...", style = MaterialTheme.typography.bodyMedium) },
                singleLine = true,
                shape = MaterialTheme.shapes.medium,
                colors = glassTextFieldColors(SentinelColors.SignalBlue),
                modifier = Modifier.weight(1f)
            )
            IconButton(
                onClick = {
                    if (questionText.isNotBlank()) {
                        onAskAiQuestion(questionText)
                    }
                },
                enabled = !isAskingAi && questionText.isNotBlank(),
                modifier = Modifier
                    .size(48.dp)
                    .liquidGlassSurface(
                        shape = RoundedCornerShape(14.dp),
                        accentTint = SentinelColors.SignalBlue,
                        strongRim = true
                    )
            ) {
                if (isAskingAi) {
                    CircularProgressIndicator(modifier = Modifier.size(18.dp), strokeWidth = 2.dp, color = SentinelColors.SignalBlue)
                } else {
                    Icon(Icons.Rounded.Send, contentDescription = "Gửi câu hỏi cho AI", tint = SentinelColors.SignalBlue, modifier = Modifier.size(18.dp))
                }
            }
        }

        aiQaAnswer?.let { (engine, reply) ->
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .liquidGlassSurface(
                        shape = RoundedCornerShape(16.dp),
                        accentTint = SentinelColors.SignalEmerald,
                        topAlpha = 0.13f,
                        strongRim = false
                    )
                    .padding(SentinelSpacing.md),
                verticalArrangement = Arrangement.spacedBy(4.dp)
            ) {
                Text(
                    text = "Trả lời từ $engine",
                    style = MaterialTheme.typography.labelMedium,
                    fontFamily = FontFamily.Monospace,
                    color = SentinelColors.SignalEmerald
                )
                Text(
                    text = reply,
                    style = MaterialTheme.typography.bodyMedium,
                    color = SentinelColors.TextPrimary
                )
            }
        }
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun GeminiConfigSection(prefs: SentinelPrefs) {
    var geminiKey by remember { mutableStateOf(prefs.geminiApiKey) }
    var selectedModel by remember { mutableStateOf(prefs.geminiModel) }
    var thinkingLevel by remember { mutableStateOf(prefs.geminiThinkingLevel) }
    var showGeminiKey by remember { mutableStateOf(false) }
    var savedGemini by remember { mutableStateOf(false) }

    LiquidGlassCard(
        modifier = Modifier.fillMaxWidth(),
        accentTint = SentinelColors.SignalBlue
    ) {
        Text("CẤU HÌNH GEMINI AI AGENT 2.0", style = MaterialTheme.typography.labelMedium, fontFamily = FontFamily.Monospace, color = SentinelColors.SignalBlue)
        Text(
            text = "Để trống vẫn chạy Offline Expert 2.0 + MITRE ATT&CK cục bộ. Khi nhập key, tự động fallback nếu model bị giới hạn.",
            style = MaterialTheme.typography.labelMedium,
            color = SentinelColors.TextSecondary
        )
        Text("Mô hình AI:", style = MaterialTheme.typography.labelMedium, color = SentinelColors.TextSecondary)
        FlowRow(
            horizontalArrangement = Arrangement.spacedBy(SentinelSpacing.sm),
            verticalArrangement = Arrangement.spacedBy(SentinelSpacing.xs)
        ) {
            SentinelPrefs.GEMINI_MODELS.forEach { (modelId, label) ->
                FilterChip(
                    selected = selectedModel == modelId,
                    onClick = {
                        selectedModel = modelId
                        prefs.geminiModel = modelId
                    },
                    label = { Text(label, style = MaterialTheme.typography.labelMedium) },
                    colors = sentinelChipColors()
                )
            }
        }
        Text("Mức độ suy luận (Thinking):", style = MaterialTheme.typography.labelMedium, color = SentinelColors.TextSecondary)
        FlowRow(
            horizontalArrangement = Arrangement.spacedBy(SentinelSpacing.sm),
            verticalArrangement = Arrangement.spacedBy(SentinelSpacing.xs)
        ) {
            listOf("low" to "Nhanh (low)", "medium" to "Cân bằng (medium)", "high" to "Chuyên sâu (high)").forEach { (level, label) ->
                FilterChip(
                    selected = thinkingLevel == level,
                    onClick = {
                        thinkingLevel = level
                        prefs.geminiThinkingLevel = level
                    },
                    label = { Text(label, style = MaterialTheme.typography.labelMedium) },
                    colors = sentinelChipColors()
                )
            }
        }
        OutlinedTextField(
            value = geminiKey,
            onValueChange = {
                geminiKey = it
                savedGemini = false
            },
            label = { Text("Gemini API Key (tùy chọn)", style = MaterialTheme.typography.labelMedium) },
            singleLine = true,
            visualTransformation = if (showGeminiKey) VisualTransformation.None else PasswordVisualTransformation(),
            trailingIcon = {
                IconButton(onClick = { showGeminiKey = !showGeminiKey }) {
                    Icon(
                        imageVector = if (showGeminiKey) Icons.Rounded.VisibilityOff else Icons.Rounded.Visibility,
                        contentDescription = if (showGeminiKey) "Ẩn Gemini API Key" else "Hiện Gemini API Key",
                        tint = SentinelColors.TextSecondary
                    )
                }
            },
            shape = MaterialTheme.shapes.medium,
            colors = glassTextFieldColors(SentinelColors.SignalBlue),
            modifier = Modifier.fillMaxWidth()
        )
        Button(
            onClick = {
                prefs.geminiApiKey = geminiKey
                prefs.geminiModel = selectedModel
                prefs.geminiThinkingLevel = thinkingLevel
                savedGemini = true
            },
            shape = MaterialTheme.shapes.medium,
            colors = ButtonDefaults.buttonColors(
                containerColor = SentinelColors.SignalBlue,
                contentColor = SentinelColors.BgCanvas
            ),
            modifier = Modifier.fillMaxWidth().heightIn(min = 46.dp)
        ) {
            Text("Lưu cấu hình AI Agent")
        }
        if (savedGemini) {
            Text("Đã lưu cấu hình Gemini AI Agent trên thiết bị.", style = MaterialTheme.typography.labelMedium, color = SentinelColors.SignalEmerald)
        }
    }
}

@Composable
private fun RemoteIocConfigSection(prefs: SentinelPrefs) {
    var url by remember { mutableStateOf(prefs.iocRulesUrl) }
    var savedUrl by remember { mutableStateOf(false) }

    LiquidGlassCard(
        modifier = Modifier.fillMaxWidth(),
        accentTint = SentinelColors.SignalEmerald
    ) {
        Text("NGUỒN REMOTE IOC RULES", style = MaterialTheme.typography.labelMedium, fontFamily = FontFamily.Monospace, color = SentinelColors.SignalEmerald)
        Text(
            text = "Cập nhật luật quét YARA IOC từ xa qua JSON mà không cần cài lại ứng dụng.",
            style = MaterialTheme.typography.labelMedium,
            color = SentinelColors.TextSecondary
        )
        OutlinedTextField(
            value = url,
            onValueChange = {
                url = it
                savedUrl = false
            },
            label = { Text("HTTPS URL file ioc_rules.json", style = MaterialTheme.typography.labelMedium) },
            singleLine = true,
            shape = MaterialTheme.shapes.medium,
            colors = glassTextFieldColors(SentinelColors.SignalEmerald),
            modifier = Modifier.fillMaxWidth()
        )
        Button(
            onClick = {
                prefs.iocRulesUrl = url
                savedUrl = true
            },
            shape = MaterialTheme.shapes.medium,
            modifier = Modifier.fillMaxWidth().heightIn(min = 46.dp)
        ) {
            Text("Lưu URL Remote IOC")
        }
        if (savedUrl) {
            Text("Đã lưu URL Remote IOC.", style = MaterialTheme.typography.labelMedium, color = SentinelColors.SignalEmerald)
        }
    }
}

@Composable
private fun AppUpdateSection() {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    val currentVersion = BuildConfig.VERSION_NAME

    var isChecking by remember { mutableStateOf(false) }
    var isDownloading by remember { mutableStateOf(false) }
    var downloadProgress by remember { mutableIntStateOf(0) }
    var updateInfo by remember { mutableStateOf<UpdateInfo?>(null) }
    var downloadedApk by remember { mutableStateOf<File?>(null) }
    var statusText by remember { mutableStateOf<String?>(null) }
    var statusIsError by remember { mutableStateOf(false) }

    LiquidGlassCard(
        modifier = Modifier.fillMaxWidth(),
        accentTint = SentinelColors.SignalBlue
    ) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically
        ) {
            Text(
                "CẬP NHẬT ỨNG DỤNG (GITHUB)",
                style = MaterialTheme.typography.labelMedium,
                fontFamily = FontFamily.Monospace,
                color = SentinelColors.SignalBlue
            )
            LiquidGlassPill(text = "v$currentVersion", color = SentinelColors.SignalEmerald)
        }

        OutlinedButton(
            onClick = {
                isChecking = true
                statusText = null
                statusIsError = false
                downloadedApk = null
                scope.launch {
                    val result = withContext(Dispatchers.IO) {
                        AppUpdater.checkLatest(currentVersion)
                    }
                    isChecking = false
                    result.onSuccess { info ->
                        updateInfo = info
                        if (info.isUpdateAvailable) {
                            statusText = "Có bản mới v${info.latestVersion}!"
                            statusIsError = false
                        } else if (info.apkUrl == null) {
                            statusText = "Bản v${info.latestVersion} chưa đính kèm file APK."
                            statusIsError = true
                        } else {
                            statusText = "Bạn đang dùng bản mới nhất (v$currentVersion)."
                            statusIsError = false
                        }
                    }.onFailure { err ->
                        statusText = err.message ?: "Không kiểm tra được bản cập nhật."
                        statusIsError = true
                    }
                }
            },
            enabled = !isChecking && !isDownloading,
            shape = MaterialTheme.shapes.medium,
            modifier = Modifier.fillMaxWidth().heightIn(min = 46.dp)
        ) {
            if (isChecking) {
                CircularProgressIndicator(
                    modifier = Modifier.size(16.dp),
                    strokeWidth = 2.dp,
                    color = SentinelColors.SignalEmerald
                )
                Spacer(Modifier.width(8.dp))
                Text("Đang kiểm tra GitHub Releases...")
            } else {
                Icon(
                    imageVector = Icons.Rounded.CloudDownload,
                    contentDescription = null,
                    modifier = Modifier.size(18.dp)
                )
                Spacer(Modifier.width(8.dp))
                Text("Kiểm tra bản cập nhật")
            }
        }

        val info = updateInfo
        if (info != null && info.isUpdateAvailable) {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .liquidGlassSurface(
                        shape = MaterialTheme.shapes.medium,
                        accentTint = SentinelColors.SignalEmerald,
                        topAlpha = 0.16f,
                        bottomAlpha = 0.05f,
                        strongRim = true
                    )
                    .padding(SentinelSpacing.md),
                verticalArrangement = Arrangement.spacedBy(SentinelSpacing.xs)
            ) {
                val sizeMb = if (info.apkSizeBytes > 0L) {
                    "%.1f MB".format(info.apkSizeBytes / (1024.0 * 1024.0))
                } else {
                    "APK"
                }
                Text(
                    "Bản mới: v${info.latestVersion} ($sizeMb)",
                    style = MaterialTheme.typography.bodyMedium,
                    fontWeight = FontWeight.SemiBold,
                    color = SentinelColors.SignalEmerald
                )
                if (info.releaseNotes.isNotBlank()) {
                    Text(
                        info.releaseNotes,
                        style = MaterialTheme.typography.labelMedium,
                        color = SentinelColors.TextSecondary,
                        maxLines = 6,
                        overflow = TextOverflow.Ellipsis
                    )
                }

                if (isDownloading) {
                    Spacer(Modifier.height(4.dp))
                    LinearProgressIndicator(
                        progress = { downloadProgress / 100f },
                        modifier = Modifier.fillMaxWidth(),
                        color = SentinelColors.SignalEmerald,
                        trackColor = SentinelColors.SurfaceElevated
                    )
                    Text(
                        "Đang tải & kiểm tra SHA-256: $downloadProgress%",
                        style = MaterialTheme.typography.labelMedium,
                        fontFamily = FontFamily.Monospace,
                        color = SentinelColors.TextSecondary
                    )
                }

                Spacer(Modifier.height(4.dp))
                val readyApk = downloadedApk
                Button(
                    onClick = {
                        if (readyApk != null && readyApk.exists()) {
                            val opened = AppUpdater.launchInstaller(context, readyApk)
                            if (!opened) {
                                statusText = "Cấp quyền 'Cài đặt ứng dụng không rõ nguồn gốc' rồi bấm lại nút cài."
                                statusIsError = false
                            }
                        } else {
                            isDownloading = true
                            downloadProgress = 0
                            statusText = null
                            statusIsError = false
                            scope.launch {
                                val res = withContext(Dispatchers.IO) {
                                    AppUpdater.downloadAndVerifyApk(context, info) { pct ->
                                        scope.launch(Dispatchers.Main) { downloadProgress = pct }
                                    }
                                }
                                isDownloading = false
                                res.onSuccess { file ->
                                    downloadedApk = file
                                    val opened = AppUpdater.launchInstaller(context, file)
                                    statusText = if (opened) {
                                        "Đã kiểm tra SHA-256 hợp lệ. Đang mở trình cài đặt..."
                                    } else {
                                        "Đã tải xong! Cấp quyền cài ứng dụng rồi bấm 'Cài đặt v${info.latestVersion}'."
                                    }
                                    statusIsError = false
                                }.onFailure { err ->
                                    statusText = err.message ?: "Tải bản cập nhật thất bại."
                                    statusIsError = true
                                }
                            }
                        }
                    },
                    enabled = !isDownloading,
                    shape = MaterialTheme.shapes.medium,
                    modifier = Modifier.fillMaxWidth().heightIn(min = 46.dp)
                ) {
                    Text(
                        if (readyApk != null && readyApk.exists()) {
                            "Cài đặt v${info.latestVersion}"
                        } else {
                            "Tải & cập nhật v${info.latestVersion}"
                        }
                    )
                }

                TextButton(
                    onClick = {
                        try {
                            val intent = Intent(Intent.ACTION_VIEW, Uri.parse(info.releasePageUrl)).apply {
                                addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
                            }
                            context.startActivity(intent)
                        } catch (_: Exception) {
                            Toast.makeText(context, "Không mở được trình duyệt", Toast.LENGTH_SHORT).show()
                        }
                    },
                    modifier = Modifier.align(Alignment.End)
                ) {
                    Text("Mở trang GitHub Releases", style = MaterialTheme.typography.labelMedium)
                }
            }
        }

        if (statusText != null) {
            Text(
                text = statusText!!,
                style = MaterialTheme.typography.labelMedium,
                color = if (statusIsError) SentinelColors.SignalRed else SentinelColors.SignalEmerald
            )
        }
    }
}

@Composable
private fun glassTextFieldColors(accent: Color = SentinelColors.SignalEmerald) =
    OutlinedTextFieldDefaults.colors(
        focusedContainerColor = SentinelColors.GlassInputFill,
        unfocusedContainerColor = SentinelColors.GlassInputFill,
        focusedBorderColor = accent,
        unfocusedBorderColor = SentinelColors.GlassRimMid,
        focusedTextColor = SentinelColors.TextPrimary,
        unfocusedTextColor = SentinelColors.TextPrimary,
        focusedLabelColor = accent,
        unfocusedLabelColor = SentinelColors.TextSecondary,
        focusedPlaceholderColor = SentinelColors.TextSecondary,
        unfocusedPlaceholderColor = SentinelColors.TextSecondary
    )

@Composable
private fun sentinelSwitchColors() = SwitchDefaults.colors(
    checkedThumbColor = SentinelColors.OnSignalEmerald,
    checkedTrackColor = SentinelColors.SignalEmerald,
    uncheckedThumbColor = SentinelColors.TextSecondary,
    uncheckedTrackColor = SentinelColors.GlassInputFill,
    uncheckedBorderColor = SentinelColors.GlassRimMid
)

@Composable
private fun sentinelChipColors() = FilterChipDefaults.filterChipColors(
    containerColor = SentinelColors.GlassInputFill,
    selectedContainerColor = SentinelColors.SignalEmerald.copy(alpha = 0.22f),
    selectedLabelColor = SentinelColors.SignalEmerald,
    labelColor = SentinelColors.TextSecondary
)

private fun riskColor(level: RiskLevel): Color = when (level) {
    RiskLevel.LOW -> SentinelColors.SignalEmerald
    RiskLevel.MEDIUM -> SentinelColors.SignalBlue
    RiskLevel.HIGH -> SentinelColors.SignalAmber
    RiskLevel.CRITICAL -> SentinelColors.SignalRed
}

private fun openAppSettings(context: Context, packageName: String) {
    try {
        val intent = Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS).apply {
            data = Uri.fromParts("package", packageName, null)
            addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        }
        context.startActivity(intent)
    } catch (_: Exception) {
        Toast.makeText(context, "Không mở được cài đặt ứng dụng", Toast.LENGTH_SHORT).show()
    }
}

private fun promptUninstallApp(context: Context, packageName: String) {
    try {
        val intent = Intent(Intent.ACTION_DELETE).apply {
            data = Uri.parse("package:$packageName")
            addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        }
        context.startActivity(intent)
    } catch (_: Exception) {
        Toast.makeText(context, "Không mở được hộp thoại gỡ cài đặt", Toast.LENGTH_SHORT).show()
    }
}

private fun copyText(context: Context, label: String, text: String) {
    val cb = context.getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager
    cb?.setPrimaryClip(ClipData.newPlainText(label, text))
    Toast.makeText(context, "Đã sao chép $label", Toast.LENGTH_SHORT).show()
}

private fun buildJsonReport(
    fw: FirewallUiState,
    dohStats: DohStats,
    dohEnabled: Boolean,
    adBlockEnabled: Boolean,
    adBlockDomainCount: Int,
    autoUpdateFeeds: Boolean,
    autoUpdateWifiOnly: Boolean,
    posture: PostureReport,
    apps: List<AuditedApp>,
    feedDomainCount: Int
): String {
    val root = JSONObject()
    val cacheStats = DnsCache.stats.value
    root.put("version", BuildConfig.VERSION_NAME)
    root.put("posture_score", posture.score)
    root.put("vpn_running", fw.isRunning)
    root.put("ipv6_dual_stack", fw.ipv6Active)
    root.put("doh_enabled", dohEnabled)
    root.put("adblock_enabled", adBlockEnabled)
    root.put("adblock_feed_domains", adBlockDomainCount)
    root.put("doh_ok_count", dohStats.successCount)
    root.put("doh_avg_latency_ms", dohStats.avgLatencyMs)
    root.put("doh_fallback_count", dohStats.fallbackCount)
    root.put("doh_circuit_open", DoHResolver.isCircuitOpen())
    root.put("dns_cache_hits", cacheStats.hits)
    root.put("dns_cache_misses", cacheStats.misses)
    root.put("dns_cache_hit_rate_pct", cacheStats.hitRatePercent())
    root.put("dns_cache_entries", cacheStats.entries)
    root.put("auto_update_24h", autoUpdateFeeds)
    root.put("auto_update_wifi_only", autoUpdateWifiOnly)
    root.put("threat_feed_domains", feedDomainCount)
    root.put("dns_queries_total", fw.totalQueries)
    root.put("dns_queries_blocked", fw.blockedQueries)
    root.put("dns_queries_ads_blocked", fw.blockedAds)
    root.put("user_ca_certs", posture.userCaCount)
    val highRisk = JSONArray()
    apps.filter { it.riskLevel == RiskLevel.HIGH || it.riskLevel == RiskLevel.CRITICAL }.forEach {
        highRisk.put(JSONObject().apply {
            put("app", it.appName)
            put("package", it.packageName)
            put("score", it.riskScore)
            put("sideloaded", it.isSideloaded)
            put("sha256", it.apkSha256)
        })
    }
    root.put("high_risk_apps", highRisk)
    return root.toString(2)
}

// ── FROSTED LIQUID GLASS UPDATE MODAL ────────────────────────────────────────
@Composable
private fun AppUpdateDialog(
    info: UpdateInfo,
    onDismiss: () -> Unit,
    onSkipVersion: () -> Unit
) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    var isDownloading by remember { mutableStateOf(false) }
    var downloadProgress by remember { mutableIntStateOf(0) }
    var downloadedApk by remember { mutableStateOf<File?>(null) }
    var statusText by remember { mutableStateOf<String?>(null) }
    var statusIsError by remember { mutableStateOf(false) }

    val sizeMb = if (info.apkSizeBytes > 0L) {
        "%.1f MB".format(info.apkSizeBytes / (1024.0 * 1024.0))
    } else {
        "APK"
    }

    Dialog(onDismissRequest = { if (!isDownloading) onDismiss() }) {
        LiquidGlassCard(
            modifier = Modifier.fillMaxWidth(),
            accentTint = SentinelColors.SignalEmerald,
            strongRim = true,
            shape = RoundedCornerShape(26.dp),
            contentPadding = PaddingValues(SentinelSpacing.lg),
            verticalArrangement = Arrangement.spacedBy(SentinelSpacing.sm)
        ) {
            Row(
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                Icon(
                    imageVector = Icons.Rounded.CloudDownload,
                    contentDescription = null,
                    tint = SentinelColors.SignalEmerald
                )
                Text(
                    text = "Có bản mới v${info.latestVersion}",
                    style = MaterialTheme.typography.titleMedium,
                    fontWeight = FontWeight.Bold,
                    color = SentinelColors.TextPrimary
                )
            }

            Text(
                text = "Hiện tại: v${info.currentVersion} -> Mới: v${info.latestVersion} ($sizeMb)",
                style = MaterialTheme.typography.labelMedium,
                fontFamily = FontFamily.Monospace,
                color = SentinelColors.SignalEmerald
            )

            Text(
                text = if (info.releaseNotes.isNotBlank()) {
                    info.releaseNotes
                } else {
                    "Bấm 'Cập nhật ngay' để tải ngầm, kiểm tra SHA-256 và cài đè trực tiếp."
                },
                style = MaterialTheme.typography.bodyMedium,
                color = SentinelColors.TextSecondary,
                maxLines = 6,
                overflow = TextOverflow.Ellipsis
            )

            if (isDownloading) {
                LinearProgressIndicator(
                    progress = { downloadProgress / 100f },
                    modifier = Modifier.fillMaxWidth(),
                    color = SentinelColors.SignalEmerald,
                    trackColor = SentinelColors.GlassRimSoft
                )
                Text(
                    text = "Đang tải & xác thực SHA-256: $downloadProgress%",
                    style = MaterialTheme.typography.labelMedium,
                    fontFamily = FontFamily.Monospace,
                    color = SentinelColors.TextSecondary
                )
            }

            if (statusText != null) {
                Text(
                    text = statusText!!,
                    style = MaterialTheme.typography.labelMedium,
                    color = if (statusIsError) SentinelColors.SignalRed else SentinelColors.SignalEmerald
                )
            }

            val readyApk = downloadedApk
            Button(
                onClick = {
                    if (readyApk != null && readyApk.exists()) {
                        val opened = AppUpdater.launchInstaller(context, readyApk)
                        if (!opened) {
                            statusText = "Cấp quyền 'Cài đặt ứng dụng không rõ nguồn gốc' rồi bấm lại."
                            statusIsError = false
                        }
                    } else {
                        isDownloading = true
                        downloadProgress = 0
                        statusText = null
                        statusIsError = false
                        scope.launch {
                            val res = withContext(Dispatchers.IO) {
                                AppUpdater.downloadAndVerifyApk(context, info) { pct ->
                                    scope.launch(Dispatchers.Main) { downloadProgress = pct }
                                }
                            }
                            isDownloading = false
                            res.onSuccess { file ->
                                downloadedApk = file
                                val opened = AppUpdater.launchInstaller(context, file)
                                statusText = if (opened) {
                                    "Đã xác thực SHA-256. Đang mở trình cài đặt..."
                                } else {
                                    "Đã tải xong! Cấp quyền cài ứng dụng rồi bấm 'Cài đặt v${info.latestVersion}'."
                                }
                                statusIsError = false
                            }.onFailure { err ->
                                statusText = err.message ?: "Tải bản cập nhật thất bại."
                                statusIsError = true
                            }
                        }
                    }
                },
                enabled = !isDownloading,
                colors = ButtonDefaults.buttonColors(
                    containerColor = SentinelColors.SignalEmerald,
                    contentColor = SentinelColors.OnSignalEmerald
                ),
                shape = MaterialTheme.shapes.medium,
                modifier = Modifier.fillMaxWidth().heightIn(min = 46.dp)
            ) {
                Text(
                    if (readyApk != null && readyApk.exists()) "Cài đặt v${info.latestVersion}"
                    else "Cập nhật ngay"
                )
            }

            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.End
            ) {
                TextButton(onClick = onSkipVersion, enabled = !isDownloading) {
                    Text("Bỏ qua bản này", color = SentinelColors.TextSecondary)
                }
                TextButton(onClick = onDismiss, enabled = !isDownloading) {
                    Text("Để sau", color = SentinelColors.TextPrimary)
                }
            }
        }
    }
}
