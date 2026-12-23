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
import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.animation.core.RepeatMode
import androidx.compose.animation.core.animateFloat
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
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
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
import androidx.compose.material.icons.rounded.Check
import androidx.compose.material.icons.rounded.Close
import androidx.compose.material.icons.rounded.CloudDownload
import androidx.compose.material.icons.rounded.ContentCopy
import androidx.compose.material.icons.rounded.DeleteForever
import androidx.compose.material.icons.rounded.DeleteOutline
import androidx.compose.material.icons.rounded.Dns
import androidx.compose.material.icons.rounded.ExpandLess
import androidx.compose.material.icons.rounded.ExpandMore
import androidx.compose.material.icons.rounded.FileOpen
import androidx.compose.material.icons.rounded.Policy
import androidx.compose.material.icons.rounded.PowerSettingsNew
import androidx.compose.material.icons.rounded.Refresh
import androidx.compose.material.icons.rounded.Security
import androidx.compose.material.icons.rounded.Settings
import androidx.compose.material.icons.rounded.Share
import androidx.compose.material.icons.rounded.Shield
import androidx.compose.material.icons.rounded.Visibility
import androidx.compose.material.icons.rounded.VisibilityOff
import androidx.compose.material.icons.rounded.WarningAmber
import androidx.compose.material3.AlertDialog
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
import androidx.compose.material3.Surface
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
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.geometry.CornerRadius
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.input.VisualTransformation
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import com.sentineldroid.security.BuildConfig
import com.sentineldroid.security.updater.AppUpdater
import com.sentineldroid.security.updater.UpdateInfo
import java.io.File
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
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
import com.sentineldroid.security.ui.theme.LiquidGlassBackdrop
import com.sentineldroid.security.ui.theme.SentinelBootSplash
import com.sentineldroid.security.ui.theme.LaserScanOverlay
import com.sentineldroid.security.ui.theme.PulseStatusDot
import com.sentineldroid.security.ui.theme.glassShimmer
import com.sentineldroid.security.ui.theme.liquidGlassSurface
import com.sentineldroid.security.ui.theme.SentinelColors
import com.sentineldroid.security.ui.theme.SentinelSpacing
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.sentineldroid.security.vpn.BlockCategory
import com.sentineldroid.security.vpn.DnsCache
import com.sentineldroid.security.vpn.DnsLogEntry
import com.sentineldroid.security.vpn.DoHResolver
import com.sentineldroid.security.vpn.DohStats
import com.sentineldroid.security.vpn.FirewallState
import com.sentineldroid.security.vpn.FirewallUiState
import org.json.JSONArray
import org.json.JSONObject

@Composable
fun MainScreen(
    firewallState: FirewallUiState,
    dohStats: DohStats,
    postureReport: PostureReport,
    auditedApps: List<AuditedApp>,
    isAuditingApps: Boolean,
    fileScanResult: FileScanResult?,
    isScanningFile: Boolean,
    isCheckingVt: Boolean,
    feedDomainCount: Int,
    feedLastUpdated: String,
    lastFeedDelta: Int,
    isUpdatingFeeds: Boolean,
    feedStatusMsg: String?,
    dohEnabled: Boolean,
    adBlockEnabled: Boolean,
    adBlockDomainCount: Int,
    autoUpdateFeeds: Boolean,
    autoUpdateWifiOnly: Boolean,
    isAutoUpdateScheduled: Boolean,
    prefs: SentinelPrefs,
    onToggleVpn: () -> Unit,
    onToggleDoh: (Boolean) -> Unit,
    onToggleAdBlock: (Boolean) -> Unit,
    onToggleAutoUpdate: (Boolean) -> Unit,
    onToggleWifiOnly: (Boolean) -> Unit,
    onRefreshAll: () -> Unit,
    onUpdateFeeds: () -> Unit,
    agentReport: AgentReport?,
    agentSteps: List<AgentStep>,
    isAgentRunning: Boolean,
    onRunAiAgent: (FileScanResult?) -> Unit,
    onExecuteAgentAction: (AgentAction) -> Unit,
    dbStats: SignatureDbStats,
    iocRuleCount: Int,
    iocRulesUpdated: String,
    isUpdatingIoc: Boolean,
    iocStatusMsg: String?,
    onUpdateIocRules: () -> Unit,
    onPickFile: () -> Unit,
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
    LiquidGlassBackdrop {
    Scaffold(
        containerColor = Color.Transparent,
        bottomBar = {
            Box(
                modifier = Modifier
                    .fillMaxWidth()
                    .navigationBarsPadding()
                    .padding(horizontal = SentinelSpacing.md, vertical = SentinelSpacing.sm)
                    .liquidGlassSurface(
                        shape = RoundedCornerShape(28.dp),
                        accentTint = SentinelColors.SignalEmerald,
                        topAlpha = 0.16f,
                        bottomAlpha = 0.06f,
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
                                indicatorColor = SentinelColors.SignalEmerald.copy(alpha = 0.14f),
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
                    (fadeIn(animationSpec = tween(220)) + slideInVertically(animationSpec = tween(220)) { it / 24 }) togetherWith fadeOut(animationSpec = tween(140))
                },
                label = "tab_transition"
            ) { tab ->
                when (tab) {
                    0 -> OverviewHeroScreen(
                        firewallState = firewallState,
                        dohEnabled = dohEnabled,
                        postureReport = postureReport,
                        auditedApps = auditedApps,
                        feedDomainCount = feedDomainCount,
                        agentReport = agentReport,
                        agentSteps = agentSteps,
                        isAgentRunning = isAgentRunning,
                        onRunAiAgent = { onRunAiAgent(fileScanResult) },
                        onExecuteAgentAction = { action ->
                            when (action.type) {
                                AgentActionType.OPEN_APPS_TAB -> selectedTab = 2
                                AgentActionType.OPEN_SYSTEM_TAB -> selectedTab = 4
                                else -> onExecuteAgentAction(action)
                            }
                        },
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
                        feedDomainCount = feedDomainCount,
                        feedLastUpdated = feedLastUpdated,
                        lastFeedDelta = lastFeedDelta,
                        isUpdatingFeeds = isUpdatingFeeds,
                        feedStatusMsg = feedStatusMsg,
                        dohEnabled = dohEnabled,
                        adBlockEnabled = adBlockEnabled,
                        adBlockDomainCount = adBlockDomainCount,
                        autoUpdateFeeds = autoUpdateFeeds,
                        autoUpdateWifiOnly = autoUpdateWifiOnly,
                        isAutoUpdateScheduled = isAutoUpdateScheduled,
                        prefs = prefs,
                        onToggleVpn = onToggleVpn,
                        onToggleDoh = onToggleDoh,
                        onToggleAdBlock = onToggleAdBlock,
                        onToggleAutoUpdate = onToggleAutoUpdate,
                        onToggleWifiOnly = onToggleWifiOnly,
                        onUpdateFeeds = onUpdateFeeds
                    )
                    2 -> AppsLedgerScreen(
                        apps = auditedApps,
                        isLoading = isAuditingApps,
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
                        agentReport = agentReport,
                        agentSteps = agentSteps,
                        isAgentRunning = isAgentRunning,
                        onPickFile = onPickFile,
                        onCheckVt = onCheckVirusTotal,
                        onAnalyzeWithAi = {
                            if (fileScanResult != null) onRunAiAgent(fileScanResult)
                        },
                        onExecuteAgentAction = { action ->
                            when (action.type) {
                                AgentActionType.OPEN_APPS_TAB -> selectedTab = 2
                                AgentActionType.OPEN_SYSTEM_TAB -> selectedTab = 4
                                else -> onExecuteAgentAction(action)
                            }
                        }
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

// ── TAB 0: HERO CONSOLE ──────────────────────────────────────────────────────
@Composable
private fun OverviewHeroScreen(
    firewallState: FirewallUiState,
    dohEnabled: Boolean,
    postureReport: PostureReport,
    auditedApps: List<AuditedApp>,
    feedDomainCount: Int,
    agentReport: AgentReport?,
    agentSteps: List<AgentStep>,
    isAgentRunning: Boolean,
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

    val animatedProgress by animateFloatAsState(
        targetValue = overallScore / 100f,
        animationSpec = tween(durationMillis = 480),
        label = "score_bar"
    )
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
        contentPadding = PaddingValues(horizontal = SentinelSpacing.lg, vertical = SentinelSpacing.lg),
        verticalArrangement = Arrangement.spacedBy(0.dp)
    ) {
        item {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    PulseStatusDot(
                        active = firewallState.isRunning,
                        color = if (firewallState.isRunning) SentinelColors.SignalEmerald else SentinelColors.SignalAmber,
                        modifier = Modifier.size(16.dp)
                    )
                    Text(
                        text = "SENTINELDROID V10.6",
                        style = MaterialTheme.typography.labelMedium,
                        color = SentinelColors.TextSecondary,
                        fontFamily = FontFamily.Monospace
                    )
                }
                Row {
                    IconButton(onClick = onExportReport, modifier = Modifier.size(48.dp)) {
                        Icon(Icons.Rounded.Share, contentDescription = "Xuất báo cáo JSON", tint = SentinelColors.TextSecondary)
                    }
                    IconButton(onClick = onRefreshAll, modifier = Modifier.size(48.dp)) {
                        Icon(Icons.Rounded.Refresh, contentDescription = "Quét lại toàn hệ thống", tint = SentinelColors.TextPrimary)
                    }
                }
            }
            Spacer(Modifier.height(SentinelSpacing.sm))
        }

        item {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .liquidGlassSurface(
                        shape = MaterialTheme.shapes.large,
                        accentTint = signalColor,
                        topAlpha = 0.15f,
                        bottomAlpha = 0.05f,
                        strongRim = true
                    )
                    .glassShimmer(active = firewallState.isRunning, durationMs = 5200, intensity = 0.08f)
                    .padding(SentinelSpacing.lg)
            ) {
            Crossfade(
                targetState = firewallState.isRunning,
                animationSpec = tween(durationMillis = 260),
                label = "vpn_status_crossfade"
            ) { running ->
                Text(
                    text = if (running) "Tường lửa đang bảo vệ" else "Tường lửa DNS đang tắt",
                    style = MaterialTheme.typography.titleMedium,
                    color = if (running) SentinelColors.SignalEmerald else SentinelColors.SignalAmber
                )
            }
            Spacer(Modifier.height(SentinelSpacing.xs))
            Row(
                verticalAlignment = Alignment.Bottom,
                horizontalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                Text(
                    text = "$animatedScore",
                    style = MaterialTheme.typography.displayLarge,
                    color = SentinelColors.TextPrimary
                )
                Text(
                    text = "/ 100 điểm an ninh",
                    style = MaterialTheme.typography.bodyMedium,
                    color = SentinelColors.TextSecondary,
                    modifier = Modifier.padding(bottom = 6.dp)
                )
            }
            Spacer(Modifier.height(SentinelSpacing.md))

            Box(
                modifier = Modifier
                    .fillMaxWidth()
                    .height(6.dp)
                    .clip(MaterialTheme.shapes.extraSmall)
                    .background(SentinelColors.SurfaceElevated)
            ) {
                Box(
                    modifier = Modifier
                        .fillMaxWidth(animatedProgress)
                        .height(6.dp)
                        .clip(MaterialTheme.shapes.extraSmall)
                        .background(signalColor)
                )
            }
            Spacer(Modifier.height(SentinelSpacing.lg))

            Button(
                onClick = onToggleVpn,
                shape = MaterialTheme.shapes.medium,
                colors = ButtonDefaults.buttonColors(
                    containerColor = if (firewallState.isRunning) SentinelColors.SignalRed else SentinelColors.SignalEmerald,
                    contentColor = if (firewallState.isRunning) SentinelColors.BgCanvas else SentinelColors.OnSignalEmerald
                ),
                modifier = Modifier
                    .fillMaxWidth()
                    .heightIn(min = 48.dp)
            ) {
                Icon(Icons.Rounded.PowerSettingsNew, contentDescription = null, modifier = Modifier.size(18.dp))
                Spacer(Modifier.width(8.dp))
                Text(
                    text = if (firewallState.isRunning) "Tắt tường lửa DNS" else "Bật tường lửa DNS cục bộ",
                    style = MaterialTheme.typography.titleMedium
                )
            }
            }
            Spacer(Modifier.height(SentinelSpacing.md))
            AiAgentSection(
                report = agentReport,
                steps = agentSteps,
                isRunning = isAgentRunning,
                buttonLabel = "Chạy AI Agent quét toàn máy",
                onRun = onRunAiAgent,
                onAction = onExecuteAgentAction
            )
            Spacer(Modifier.height(SentinelSpacing.xl))
        }

        item {
            HorizontalDivider(color = SentinelColors.DividerHairline)
            Spacer(Modifier.height(SentinelSpacing.lg))
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Text("Lưu lượng DNS gần đây", style = MaterialTheme.typography.titleMedium, color = SentinelColors.TextPrimary)
                Text(
                    text = if (firewallState.blockedAds > 0L) {
                        "${firewallState.blockedQueries} chặn (${firewallState.blockedAds} QC) / ${firewallState.totalQueries} lọc"
                    } else {
                        "${firewallState.blockedQueries} chặn / ${firewallState.totalQueries} lọc"
                    },
                    style = MaterialTheme.typography.labelMedium,
                    color = SentinelColors.TextSecondary,
                    fontFamily = FontFamily.Monospace
                )
            }
            Spacer(Modifier.height(SentinelSpacing.md))
            DnsActivityStrip(
                logs = firewallState.logs,
                modifier = Modifier
                    .fillMaxWidth()
                    .height(44.dp)
                    .clickable { onNavigateTab(1) }
                    .semantics { contentDescription = "Biểu đồ lưu lượng DNS gần đây, chạm để mở tường lửa" }
            )
            Spacer(Modifier.height(SentinelSpacing.lg))
        }

        item {
            HorizontalDivider(color = SentinelColors.DividerHairline)
            TelemetryLedgerRow(
                label = "Threat feeds mã độc",
                value = if (feedDomainCount > 0) "$feedDomainCount domain" else "Chưa tải",
                valueColor = if (feedDomainCount > 0) SentinelColors.SignalEmerald else SentinelColors.SignalAmber,
                onClick = { onNavigateTab(1) }
            )
            HorizontalDivider(color = SentinelColors.DividerHairline)
            TelemetryLedgerRow(
                label = "Upstream DNS",
                value = if (dohEnabled) "${firewallState.upstreamDns} " + (if (DoHResolver.isCircuitOpen()) "[Breaker]" else "[DoH]") else "${firewallState.upstreamDns} [UDP]",
                valueColor = SentinelColors.SignalBlue,
                onClick = { onNavigateTab(1) }
            )
            HorizontalDivider(color = SentinelColors.DividerHairline)
            TelemetryLedgerRow(
                label = "Ứng dụng rủi ro cao",
                value = if (highRiskCount > 0) "$highRiskCount ứng dụng" else "Không có",
                valueColor = if (highRiskCount > 0) SentinelColors.SignalRed else SentinelColors.SignalEmerald,
                onClick = { onNavigateTab(2) }
            )
            HorizontalDivider(color = SentinelColors.DividerHairline)
            TelemetryLedgerRow(
                label = "Ứng dụng cài ngoài (sideload)",
                value = "$sideloadCount",
                valueColor = if (sideloadCount > 0) SentinelColors.SignalAmber else SentinelColors.TextPrimary,
                onClick = { onNavigateTab(2) }
            )
            HorizontalDivider(color = SentinelColors.DividerHairline)
            Spacer(Modifier.height(SentinelSpacing.section))
        }

        item {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Text("Cảnh báo thiết bị", style = MaterialTheme.typography.titleMedium, color = SentinelColors.TextPrimary)
                Text(
                    text = "${failedChecks.size} mục",
                    style = MaterialTheme.typography.labelMedium,
                    color = if (failedChecks.isEmpty()) SentinelColors.SignalEmerald else SentinelColors.SignalAmber
                )
            }
            Spacer(Modifier.height(SentinelSpacing.sm))
        }

        if (failedChecks.isEmpty()) {
            item {
                Text(
                    text = "Tất cả kiểm tra an ninh thiết bị đều đạt.",
                    style = MaterialTheme.typography.bodyMedium,
                    color = SentinelColors.SignalEmerald,
                    modifier = Modifier.padding(vertical = SentinelSpacing.md)
                )
            }
        } else {
            items(failedChecks, key = { it.title }) { check ->
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .clickable { onNavigateTab(4) }
                        .padding(vertical = SentinelSpacing.md),
                    verticalAlignment = Alignment.Top
                ) {
                    Icon(
                        Icons.Rounded.WarningAmber,
                        contentDescription = null,
                        tint = SentinelColors.SignalAmber,
                        modifier = Modifier.size(18.dp).padding(top = 2.dp)
                    )
                    Spacer(Modifier.width(SentinelSpacing.md))
                    Column(Modifier.weight(1f)) {
                        Text(check.title, style = MaterialTheme.typography.bodyMedium, fontWeight = FontWeight.Medium, color = SentinelColors.TextPrimary)
                        Text(check.status, style = MaterialTheme.typography.labelMedium, color = SentinelColors.SignalAmber)
                    }
                }
                HorizontalDivider(color = SentinelColors.DividerHairline)
            }
        }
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
                entry == null -> SentinelColors.SurfaceElevated
                entry.blocked -> SentinelColors.SignalRed
                else -> SentinelColors.SignalEmerald
            }
            val barHeight = when {
                entry == null -> size.height * 0.22f
                entry.blocked -> size.height * 0.92f
                else -> size.height * 0.52f
            }
            val y = size.height - barHeight
            drawRoundRect(
                color = color,
                topLeft = Offset(x, y),
                size = Size(barWidth, barHeight),
                cornerRadius = CornerRadius(2.dp.toPx(), 2.dp.toPx())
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
            .heightIn(min = 52.dp)
            .clickable(onClick = onClick)
            .padding(vertical = SentinelSpacing.md),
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

// ── TAB 1: FIREWALL DASHBOARD (Live Feeds + Upstream DNS + dmesg stream) ─────
@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun FirewallDashboardScreen(
    firewallState: FirewallUiState,
    dohStats: DohStats,
    feedDomainCount: Int,
    feedLastUpdated: String,
    lastFeedDelta: Int,
    isUpdatingFeeds: Boolean,
    feedStatusMsg: String?,
    dohEnabled: Boolean,
    adBlockEnabled: Boolean,
    adBlockDomainCount: Int,
    autoUpdateFeeds: Boolean,
    autoUpdateWifiOnly: Boolean,
    isAutoUpdateScheduled: Boolean,
    prefs: SentinelPrefs,
    onToggleVpn: () -> Unit,
    onToggleDoh: (Boolean) -> Unit,
    onToggleAdBlock: (Boolean) -> Unit,
    onToggleAutoUpdate: (Boolean) -> Unit,
    onToggleWifiOnly: (Boolean) -> Unit,
    onUpdateFeeds: () -> Unit
) {
    var domainInput by remember { mutableStateOf("") }
    var customDomains by remember { mutableStateOf(prefs.getCustomBlockedDomains().sorted()) }
    var selectedDns by remember { mutableStateOf(prefs.upstreamDns) }
    var logFilter by rememberSaveable { mutableIntStateOf(0) }

    val filteredLogs = remember(firewallState.logs, logFilter) {
        when (logFilter) {
            1 -> firewallState.logs.filter { it.blocked }
            2 -> firewallState.logs.filter { it.blocked && it.category == BlockCategory.AD }
            3 -> firewallState.logs.filter { !it.blocked }
            else -> firewallState.logs
        }
    }

    LazyColumn(
        contentPadding = PaddingValues(horizontal = SentinelSpacing.lg, vertical = SentinelSpacing.lg),
        verticalArrangement = Arrangement.spacedBy(0.dp)
    ) {
        item {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Column {
                    Text("Tường lửa DNS", style = MaterialTheme.typography.titleLarge, color = SentinelColors.TextPrimary)
                    Text(
                        text = if (firewallState.isRunning) "Đang lọc qua $selectedDns" else "Chưa kích hoạt",
                        style = MaterialTheme.typography.labelMedium,
                        color = if (firewallState.isRunning) SentinelColors.SignalEmerald else SentinelColors.TextSecondary,
                        fontFamily = FontFamily.Monospace
                    )
                }
                Button(
                    onClick = onToggleVpn,
                    shape = MaterialTheme.shapes.medium,
                    colors = ButtonDefaults.buttonColors(
                        containerColor = if (firewallState.isRunning) SentinelColors.SignalRed else SentinelColors.SignalEmerald,
                        contentColor = if (firewallState.isRunning) SentinelColors.BgCanvas else SentinelColors.OnSignalEmerald
                    ),
                    modifier = Modifier.heightIn(min = 48.dp)
                ) {
                    Text(if (firewallState.isRunning) "Dừng" else "Bật", style = MaterialTheme.typography.bodyMedium, fontWeight = FontWeight.SemiBold)
                }
            }
            Spacer(Modifier.height(SentinelSpacing.lg))
        }

        // Live Threat Feed updater section
        item {
            Text("BLOCKLIST MÃ ĐỘC TRỰC TUYẾN", style = MaterialTheme.typography.labelMedium, color = SentinelColors.TextSecondary)
            Spacer(Modifier.height(SentinelSpacing.sm))
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Column(Modifier.weight(1f)) {
                    Text(
                        text = if (feedDomainCount > 0) "$feedDomainCount domain đang chặn" else "Chưa tải blocklist trực tuyến",
                        style = MaterialTheme.typography.bodyMedium,
                        fontWeight = FontWeight.SemiBold,
                        color = if (feedDomainCount > 0) SentinelColors.SignalEmerald else SentinelColors.SignalAmber
                    )
                    Text(
                        text = "Cập nhật: $feedLastUpdated (URLhaus, Phishing Army, StevenBlack)",
                        style = MaterialTheme.typography.labelMedium,
                        color = SentinelColors.TextSecondary
                    )
                }
                Spacer(Modifier.width(SentinelSpacing.sm))
                OutlinedButton(
                    onClick = onUpdateFeeds,
                    enabled = !isUpdatingFeeds,
                    shape = MaterialTheme.shapes.medium,
                    modifier = Modifier.heightIn(min = 48.dp)
                ) {
                    if (isUpdatingFeeds) {
                        CircularProgressIndicator(
                            modifier = Modifier.size(16.dp),
                            strokeWidth = 2.dp,
                            color = SentinelColors.SignalEmerald
                        )
                    } else {
                        Icon(Icons.Rounded.CloudDownload, contentDescription = null, modifier = Modifier.size(18.dp))
                    }
                    Spacer(Modifier.width(6.dp))
                    Text(if (isUpdatingFeeds) "Đang tải" else "Cập nhật", style = MaterialTheme.typography.labelMedium)
                }
            }
            if (lastFeedDelta != 0) {
                Spacer(Modifier.height(SentinelSpacing.xs))
                Text(
                    text = if (lastFeedDelta > 0) "Lần cập nhật trước: +$lastFeedDelta domain mới" else "Lần cập nhật trước: $lastFeedDelta domain",
                    style = MaterialTheme.typography.labelMedium,
                    color = SentinelColors.SignalEmerald,
                    fontFamily = FontFamily.Monospace
                )
            }
            feedStatusMsg?.let { msg ->
                Spacer(Modifier.height(SentinelSpacing.xs))
                Text(msg, style = MaterialTheme.typography.labelMedium, color = SentinelColors.SignalBlue)
            }
            Spacer(Modifier.height(SentinelSpacing.md))
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .heightIn(min = 48.dp),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Column(Modifier.weight(1f)) {
                    Text(
                        text = "Tự cập nhật mỗi 24 giờ",
                        style = MaterialTheme.typography.bodyMedium,
                        fontWeight = FontWeight.Medium,
                        color = SentinelColors.TextPrimary
                    )
                    Text(
                        text = if (autoUpdateFeeds && isAutoUpdateScheduled) {
                            if (autoUpdateWifiOnly) "Đã lên lịch nền (chỉ Wi-Fi, kèm thông báo)"
                            else "Đã lên lịch nền (mọi mạng, kèm thông báo)"
                        } else if (autoUpdateFeeds) {
                            "Đang chờ hệ thống kích hoạt lịch nền"
                        } else {
                            "Đang tắt tự động cập nhật nền"
                        },
                        style = MaterialTheme.typography.labelMedium,
                        color = SentinelColors.TextSecondary
                    )
                }
                Switch(
                    checked = autoUpdateFeeds,
                    onCheckedChange = onToggleAutoUpdate,
                    colors = sentinelSwitchColors()
                )
            }
            AnimatedVisibility(visible = autoUpdateFeeds) {
                Row(
                    modifier = Modifier.padding(top = SentinelSpacing.xs),
                    horizontalArrangement = Arrangement.spacedBy(SentinelSpacing.sm)
                ) {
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
            Spacer(Modifier.height(SentinelSpacing.md))
            HorizontalDivider(color = SentinelColors.DividerHairline)
            Spacer(Modifier.height(SentinelSpacing.lg))
        }

        // Upstream DNS radio hairline rows
        item {
            Text("MÁY CHỦ DNS", style = MaterialTheme.typography.labelMedium, color = SentinelColors.TextSecondary)
            Spacer(Modifier.height(SentinelSpacing.xs))
            SentinelPrefs.DNS_PRESETS.forEach { (ip, label) ->
                val isSelected = selectedDns == ip
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .heightIn(min = 48.dp)
                        .clickable {
                            selectedDns = ip
                            prefs.upstreamDns = ip
                        }
                        .padding(vertical = SentinelSpacing.sm),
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
                HorizontalDivider(color = SentinelColors.DividerHairline)
            }
            Spacer(Modifier.height(SentinelSpacing.md))
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .heightIn(min = 48.dp),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Column(Modifier.weight(1f)) {
                    Text(
                        text = "Mã hóa DNS-over-HTTPS (DoH)",
                        style = MaterialTheme.typography.bodyMedium,
                        fontWeight = FontWeight.SemiBold,
                        color = if (dohEnabled) SentinelColors.SignalBlue else SentinelColors.TextPrimary
                    )
                    Text(
                        text = if (dohEnabled) {
                            "RFC 8484 • ${SentinelPrefs.dohEndpointFor(selectedDns)}"
                        } else {
                            "Đang dùng UDP cổng 53 không mã hóa"
                        },
                        style = MaterialTheme.typography.labelMedium,
                        fontFamily = FontFamily.Monospace,
                        color = SentinelColors.TextSecondary,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis
                    )
                }
                Spacer(Modifier.width(SentinelSpacing.sm))
                Switch(
                    checked = dohEnabled,
                    onCheckedChange = onToggleDoh,
                    colors = sentinelSwitchColors()
                )
            }
            Spacer(Modifier.height(SentinelSpacing.sm))
            HorizontalDivider(color = SentinelColors.DividerHairline)
            Spacer(Modifier.height(SentinelSpacing.sm))
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .heightIn(min = 48.dp),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Column(Modifier.weight(1f)) {
                    Text(
                        text = "Chặn quảng cáo & Tracker web",
                        style = MaterialTheme.typography.bodyMedium,
                        fontWeight = FontWeight.SemiBold,
                        color = if (adBlockEnabled) SentinelColors.SignalAmber else SentinelColors.TextPrimary
                    )
                    Text(
                        text = if (adBlockEnabled) {
                            val feedLabel = if (adBlockDomainCount > 0) "$adBlockDomainCount domain (OISD Small + AdGuard)" else "Bộ lọc nội bộ (bấm Cập nhật để tải feed)"
                            "$feedLabel • Chặn DoH canary"
                        } else {
                            "Đang tắt — chỉ chặn mã độc / phishing"
                        },
                        style = MaterialTheme.typography.labelMedium,
                        color = SentinelColors.TextSecondary,
                        maxLines = 2,
                        overflow = TextOverflow.Ellipsis
                    )
                }
                Spacer(Modifier.width(SentinelSpacing.sm))
                Switch(
                    checked = adBlockEnabled,
                    onCheckedChange = onToggleAdBlock,
                    colors = sentinelSwitchColors()
                )
            }
            val cacheStats by DnsCache.stats.collectAsStateWithLifecycle()
            val breakerOpen = remember(dohStats) { DoHResolver.isCircuitOpen() }
            if (dohEnabled || dohStats.successCount > 0 || dohStats.fallbackCount > 0) {
                Spacer(Modifier.height(SentinelSpacing.xs))
                Text(
                    text = "DoH OK: ${dohStats.successCount}  |  UDP fallback: ${dohStats.fallbackCount}" +
                        (if (dohStats.lastLatencyMs > 0L) "  |  ${dohStats.lastLatencyMs} ms" else "") +
                        (if (breakerOpen) "  |  BREAKER MỞ" else ""),
                    style = MaterialTheme.typography.labelMedium,
                    fontFamily = FontFamily.Monospace,
                    color = if (breakerOpen) SentinelColors.SignalAmber else SentinelColors.TextSecondary
                )
            }
            if (cacheStats.hits > 0L || cacheStats.misses > 0L || cacheStats.entries > 0) {
                Spacer(Modifier.height(4.dp))
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Text(
                        text = "Cache TTL: ${cacheStats.hits} hit / ${cacheStats.misses} miss (${cacheStats.hitRatePercent()}%) • ${cacheStats.entries} mục",
                        style = MaterialTheme.typography.labelMedium,
                        fontFamily = FontFamily.Monospace,
                        color = SentinelColors.SignalEmerald,
                        modifier = Modifier.weight(1f),
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis
                    )
                    if (cacheStats.entries > 0) {
                        Spacer(Modifier.width(8.dp))
                        TextButton(
                            onClick = { DnsCache.clear() },
                            contentPadding = PaddingValues(horizontal = 8.dp, vertical = 0.dp),
                            modifier = Modifier.heightIn(min = 32.dp)
                        ) {
                            Text(
                                text = "Xóa cache",
                                style = MaterialTheme.typography.labelMedium,
                                color = SentinelColors.TextSecondary
                            )
                        }
                    }
                }
            }
            Spacer(Modifier.height(SentinelSpacing.xl))
        }

        // Inline custom block input
        item {
            Text("LUẬT TỰ CHẶN", style = MaterialTheme.typography.labelMedium, color = SentinelColors.TextSecondary)
            Spacer(Modifier.height(SentinelSpacing.sm))
            Row(
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(SentinelSpacing.sm)
            ) {
                OutlinedTextField(
                    value = domainInput,
                    onValueChange = { domainInput = it },
                    label = { Text("Tên miền cần chặn", style = MaterialTheme.typography.labelMedium) },
                    placeholder = { Text("tracker.example.com", style = MaterialTheme.typography.bodyMedium) },
                    singleLine = true,
                    shape = MaterialTheme.shapes.medium,
                    colors = OutlinedTextFieldDefaults.colors(
                        focusedBorderColor = SentinelColors.SignalEmerald,
                        unfocusedBorderColor = SentinelColors.DividerHairline,
                        focusedTextColor = SentinelColors.TextPrimary,
                        unfocusedTextColor = SentinelColors.TextPrimary
                    ),
                    modifier = Modifier.weight(1f)
                )
                Button(
                    onClick = {
                        if (domainInput.isNotBlank()) {
                            prefs.addCustomBlockedDomain(domainInput)
                            customDomains = prefs.getCustomBlockedDomains().sorted()
                            domainInput = ""
                        }
                    },
                    shape = MaterialTheme.shapes.medium,
                    modifier = Modifier.heightIn(min = 48.dp)
                ) {
                    Text("Thêm")
                }
            }
            if (customDomains.isNotEmpty()) {
                Spacer(Modifier.height(SentinelSpacing.sm))
                FlowRow(
                    horizontalArrangement = Arrangement.spacedBy(SentinelSpacing.sm),
                    verticalArrangement = Arrangement.spacedBy(SentinelSpacing.xs)
                ) {
                    customDomains.forEach { d ->
                        Surface(
                            color = SentinelColors.SignalRed.copy(alpha = 0.14f),
                            shape = MaterialTheme.shapes.extraSmall
                        ) {
                            Row(
                                modifier = Modifier
                                    .clickable {
                                        prefs.removeCustomBlockedDomain(d)
                                        customDomains = prefs.getCustomBlockedDomains().sorted()
                                    }
                                    .padding(horizontal = 8.dp, vertical = 6.dp),
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.spacedBy(4.dp)
                            ) {
                                Text(d, style = MaterialTheme.typography.labelMedium, color = SentinelColors.SignalRed, fontFamily = FontFamily.Monospace)
                                Icon(Icons.Rounded.Close, contentDescription = "Xóa $d", tint = SentinelColors.SignalRed, modifier = Modifier.size(14.dp))
                            }
                        }
                    }
                }
            }
            Spacer(Modifier.height(SentinelSpacing.xl))
        }

        // Log stream header & filters
        item {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Text("NHẬT KÝ GÓI TIN (${filteredLogs.size})", style = MaterialTheme.typography.labelMedium, color = SentinelColors.TextSecondary)
                IconButton(onClick = { FirewallState.clearLogs() }, modifier = Modifier.size(48.dp)) {
                    Icon(Icons.Rounded.DeleteOutline, contentDescription = "Xóa nhật ký DNS", tint = SentinelColors.TextSecondary)
                }
            }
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
                    label = { Text("Đã chặn", style = MaterialTheme.typography.labelMedium) },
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
            Spacer(Modifier.height(SentinelSpacing.sm))
            HorizontalDivider(color = SentinelColors.DividerHairline)
        }

        if (filteredLogs.isEmpty()) {
            item {
                Text(
                    text = if (firewallState.isRunning) "Chưa có truy vấn DNS nào khớp bộ lọc." else "Bật tường lửa để bắt đầu ghi lưu lượng DNS.",
                    style = MaterialTheme.typography.bodyMedium,
                    color = SentinelColors.TextSecondary,
                    modifier = Modifier.padding(vertical = SentinelSpacing.xl)
                )
            }
        } else {
            items(filteredLogs, key = { it.id }) { log ->
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(vertical = SentinelSpacing.sm),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Text(
                        text = log.timestamp,
                        style = MaterialTheme.typography.labelMedium,
                        color = SentinelColors.TextSecondary,
                        fontFamily = FontFamily.Monospace
                    )
                    Spacer(Modifier.width(10.dp))
                    Column(Modifier.weight(1f)) {
                        Text(
                            text = log.domain,
                            style = MaterialTheme.typography.labelMedium,
                            fontFamily = FontFamily.Monospace,
                            color = when {
                                log.blocked && log.category == BlockCategory.AD -> SentinelColors.SignalAmber
                                log.blocked -> SentinelColors.SignalRed
                                else -> SentinelColors.TextPrimary
                            },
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
                    Spacer(Modifier.width(8.dp))
                    val isCacheLog = !log.blocked && log.reason.contains("[CACHE]")
                    val isBreakerLog = !log.blocked && log.reason.contains("[UDP (breaker)]")
                    val isThrottledLog = !log.blocked && log.reason.contains("[THROTTLED]")
                    val isDohLog = !log.blocked && log.reason.contains("[DoH]")
                    val badgeBg = when {
                        log.blocked -> SentinelColors.SignalRed.copy(alpha = 0.16f)
                        isBreakerLog || isThrottledLog -> SentinelColors.SignalAmber.copy(alpha = 0.16f)
                        isDohLog -> SentinelColors.SignalBlue.copy(alpha = 0.16f)
                        isCacheLog -> SentinelColors.SignalEmerald.copy(alpha = 0.16f)
                        else -> SentinelColors.SurfaceElevated
                    }
                    val badgeFg = when {
                        log.blocked -> SentinelColors.SignalRed
                        isBreakerLog || isThrottledLog -> SentinelColors.SignalAmber
                        isDohLog -> SentinelColors.SignalBlue
                        isCacheLog -> SentinelColors.SignalEmerald
                        else -> SentinelColors.TextSecondary
                    }
                    val badgeText = when {
                        log.blocked -> "CHẶN"
                        isCacheLog -> "CACHE"
                        isBreakerLog -> "BREAKER"
                        isThrottledLog -> "LIMIT"
                        isDohLog -> "DoH"
                        else -> "UDP"
                    }
                    Box(
                        modifier = Modifier
                            .clip(MaterialTheme.shapes.extraSmall)
                            .background(badgeBg)
                            .padding(horizontal = 6.dp, vertical = 3.dp)
                    ) {
                        Text(
                            text = badgeText,
                            style = MaterialTheme.typography.labelMedium,
                            fontWeight = FontWeight.SemiBold,
                            color = badgeFg
                        )
                    }
                }
                HorizontalDivider(color = SentinelColors.DividerHairline)
            }
        }
    }
}

// ── TAB 2: APPS AUDIT LEDGER (Real uninstall & app-settings remediation) ─────
@Composable
private fun AppsLedgerScreen(
    apps: List<AuditedApp>,
    isLoading: Boolean,
    onRefresh: () -> Unit
) {
    val context = LocalContext.current
    var filterMode by rememberSaveable { mutableIntStateOf(0) }
    var expandedPkg by rememberSaveable { mutableStateOf<String?>(null) }

    val highCount = remember(apps) { apps.count { it.riskLevel == RiskLevel.HIGH || it.riskLevel == RiskLevel.CRITICAL } }
    val sideloadCount = remember(apps) { apps.count { it.isSideloaded } }
    val filtered = remember(apps, filterMode) {
        when (filterMode) {
            1 -> apps.filter { it.riskLevel == RiskLevel.HIGH || it.riskLevel == RiskLevel.CRITICAL }
            2 -> apps.filter { it.isSideloaded }
            else -> apps
        }
    }

    LazyColumn(
        contentPadding = PaddingValues(horizontal = SentinelSpacing.lg, vertical = SentinelSpacing.lg),
        verticalArrangement = Arrangement.spacedBy(0.dp)
    ) {
        item {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Text("Kiểm tra ứng dụng", style = MaterialTheme.typography.titleLarge, color = SentinelColors.TextPrimary)
                IconButton(onClick = onRefresh, modifier = Modifier.size(48.dp)) {
                    Icon(Icons.Rounded.Refresh, contentDescription = "Quét lại ứng dụng", tint = SentinelColors.SignalEmerald)
                }
            }
            Spacer(Modifier.height(SentinelSpacing.sm))
            Row(horizontalArrangement = Arrangement.spacedBy(SentinelSpacing.sm)) {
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
            }
            Spacer(Modifier.height(SentinelSpacing.sm))
            HorizontalDivider(color = SentinelColors.DividerHairline)
        }

        if (isLoading) {
            item {
                Box(Modifier.fillMaxWidth().padding(32.dp), contentAlignment = Alignment.Center) {
                    CircularProgressIndicator(color = SentinelColors.SignalEmerald)
                }
            }
        } else if (filtered.isEmpty()) {
            item {
                Text(
                    text = "Không có ứng dụng nào trong nhóm lọc này.",
                    style = MaterialTheme.typography.bodyMedium,
                    color = SentinelColors.TextSecondary,
                    modifier = Modifier.padding(vertical = SentinelSpacing.xl)
                )
            }
        } else {
            items(filtered, key = { it.packageName }) { app ->
                val color = riskColor(app.riskLevel)
                val expanded = expandedPkg == app.packageName
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .clickable { expandedPkg = if (expanded) null else app.packageName }
                ) {
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(vertical = SentinelSpacing.md),
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Box(
                            modifier = Modifier
                                .width(3.dp)
                                .height(36.dp)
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
                                text = "${app.riskLevel.label} • ${app.installer}",
                                style = MaterialTheme.typography.labelMedium,
                                color = SentinelColors.TextSecondary,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis
                            )
                        }
                        Spacer(Modifier.width(SentinelSpacing.sm))
                        Text(
                            text = "${app.riskScore}",
                            style = MaterialTheme.typography.titleMedium,
                            fontFamily = FontFamily.Monospace,
                            color = color
                        )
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
                                .background(SentinelColors.SurfaceBar)
                                .padding(SentinelSpacing.md),
                            verticalArrangement = Arrangement.spacedBy(8.dp)
                        ) {
                            Text(
                                text = app.packageName,
                                style = MaterialTheme.typography.labelMedium,
                                fontFamily = FontFamily.Monospace,
                                color = SentinelColors.SignalBlue
                            )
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
                                    .padding(vertical = 4.dp),
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.SpaceBetween
                            ) {
                                Text(
                                    text = "SHA-256: ${app.apkSha256.take(24)}...",
                                    style = MaterialTheme.typography.labelMedium,
                                    fontFamily = FontFamily.Monospace,
                                    color = SentinelColors.TextSecondary
                                )
                                Icon(Icons.Rounded.ContentCopy, contentDescription = "Sao chép SHA-256", tint = SentinelColors.TextSecondary, modifier = Modifier.size(16.dp))
                            }

                            // Real Android remediation actions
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
                    HorizontalDivider(color = SentinelColors.DividerHairline)
                }
            }
        }
    }
}

// ── TAB 3: FILE SCANNER WORKBENCH ────────────────────────────────────────────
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
    agentReport: AgentReport?,
    agentSteps: List<AgentStep>,
    isAgentRunning: Boolean,
    onPickFile: () -> Unit,
    onCheckVt: () -> Unit,
    onAnalyzeWithAi: () -> Unit,
    onExecuteAgentAction: (AgentAction) -> Unit
) {
    val context = LocalContext.current

    LazyColumn(
        contentPadding = PaddingValues(horizontal = SentinelSpacing.lg, vertical = SentinelSpacing.lg),
        verticalArrangement = Arrangement.spacedBy(SentinelSpacing.lg)
    ) {
        item {
            Text("Quét APK trước khi cài", style = MaterialTheme.typography.titleLarge, color = SentinelColors.TextPrimary)
            Spacer(Modifier.height(SentinelSpacing.xs))
            Text(
                text = "Phân tích tĩnh SHA-256, Entropy, $iocRuleCount luật IOC kiểu YARA (.dex/.so) và payload ẩn.",
                style = MaterialTheme.typography.bodyMedium,
                color = SentinelColors.TextSecondary
            )
            Spacer(Modifier.height(SentinelSpacing.lg))

            Box(
                modifier = Modifier
                    .fillMaxWidth()
                    .liquidGlassSurface(
                        shape = MaterialTheme.shapes.large,
                        accentTint = SentinelColors.SignalEmerald,
                        topAlpha = 0.16f,
                        bottomAlpha = 0.05f,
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
                        modifier = Modifier.size(28.dp)
                    )
                    Text(
                        text = if (isScanning) "Đang quét laser & phân tích..." else "Chọn file .apk hoặc archive",
                        style = MaterialTheme.typography.titleMedium,
                        color = SentinelColors.TextPrimary
                    )
                    Text(
                        text = "Chạm để mở trình chọn file Android",
                        style = MaterialTheme.typography.labelMedium,
                        color = SentinelColors.TextSecondary
                    )
                }
            }

            Spacer(Modifier.height(SentinelSpacing.md))
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Column(Modifier.weight(1f)) {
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
                }
                Spacer(Modifier.width(SentinelSpacing.sm))
                OutlinedButton(
                    onClick = onUpdateIocRules,
                    enabled = !isUpdatingIoc,
                    shape = MaterialTheme.shapes.medium,
                    modifier = Modifier.heightIn(min = 44.dp)
                ) {
                    if (isUpdatingIoc) {
                        CircularProgressIndicator(
                            modifier = Modifier.size(16.dp),
                            strokeWidth = 2.dp,
                            color = SentinelColors.SignalEmerald
                        )
                    } else {
                        Icon(Icons.Rounded.CloudDownload, contentDescription = null, modifier = Modifier.size(16.dp))
                    }
                    Spacer(Modifier.width(6.dp))
                    Text(if (isUpdatingIoc) "Đang tải" else "Cập nhật IOC", style = MaterialTheme.typography.labelMedium)
                }
            }
            iocStatusMsg?.let { msg ->
                Spacer(Modifier.height(SentinelSpacing.xs))
                Text(msg, style = MaterialTheme.typography.labelMedium, color = SentinelColors.SignalBlue)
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
            item {
                Column(verticalArrangement = Arrangement.spacedBy(SentinelSpacing.md)) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Column(Modifier.weight(1f)) {
                            Text(result.fileName, style = MaterialTheme.typography.titleMedium, color = SentinelColors.TextPrimary, maxLines = 2, overflow = TextOverflow.Ellipsis)
                            Text(
                                text = "${result.riskLevel.label} • ${result.fileSizeBytes / 1024} KB",
                                style = MaterialTheme.typography.labelMedium,
                                color = color
                            )
                        }
                        Text(
                            text = "${result.riskScore}/100",
                            style = MaterialTheme.typography.titleLarge,
                            fontFamily = FontFamily.Monospace,
                            color = color
                        )
                    }

                    HorizontalDivider(color = SentinelColors.DividerHairline)
                    EntropyGauge(entropy = result.entropy)
                    HorizontalDivider(color = SentinelColors.DividerHairline)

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
                                text = "PHÁT HIỆN CHỮ KÝ: $hit",
                                style = MaterialTheme.typography.bodyMedium,
                                fontWeight = FontWeight.Bold,
                                color = SentinelColors.SignalRed
                            )
                        }
                    }

                    if (result.packageName != null) {
                        KeyValueMonoRow("Package", "${result.packageName} (${result.versionName})")
                    }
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
                            Text("SHA-256", style = MaterialTheme.typography.labelMedium, color = SentinelColors.TextSecondary)
                            Text(result.sha256, style = MaterialTheme.typography.labelMedium, fontFamily = FontFamily.Monospace, color = SentinelColors.TextPrimary)
                        }
                        Icon(Icons.Rounded.ContentCopy, contentDescription = "Sao chép SHA-256", tint = SentinelColors.SignalBlue, modifier = Modifier.size(18.dp))
                    }

                    OutlinedButton(
                        onClick = onCheckVt,
                        enabled = !isCheckingVt,
                        shape = MaterialTheme.shapes.medium,
                        modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp)
                    ) {
                        Icon(Icons.Rounded.Security, contentDescription = null, modifier = Modifier.size(18.dp))
                        Spacer(Modifier.width(8.dp))
                        Text(if (isCheckingVt) "Đang tra VirusTotal..." else "Tra hash trên VirusTotal API")
                    }

                    result.virusTotalSummary?.let { summary ->
                        Text(summary, style = MaterialTheme.typography.bodyMedium, color = SentinelColors.SignalBlue)
                    }

                    HorizontalDivider(color = SentinelColors.DividerHairline)
                    AiAgentSection(
                        report = agentReport,
                        steps = agentSteps,
                        isRunning = isAgentRunning,
                        buttonLabel = "Nhờ AI Agent phân tích file này",
                        onRun = onAnalyzeWithAi,
                        onAction = onExecuteAgentAction
                    )
                }
            }

            if (result.suspiciousEntries.isNotEmpty() || result.iocFindings.isNotEmpty()) {
                item {
                    HorizontalDivider(color = SentinelColors.DividerHairline)
                    Spacer(Modifier.height(SentinelSpacing.sm))
                    Text("DẤU HIỆU IOC PHÁT HIỆN (${result.suspiciousEntries.size + result.iocFindings.size})", style = MaterialTheme.typography.labelMedium, color = SentinelColors.SignalAmber)
                    Spacer(Modifier.height(SentinelSpacing.sm))
                    result.suspiciousEntries.forEach {
                        Text("• $it", style = MaterialTheme.typography.bodyMedium, color = SentinelColors.SignalRed)
                    }
                    result.iocFindings.forEach {
                        Text("• $it", style = MaterialTheme.typography.bodyMedium, color = SentinelColors.TextPrimary)
                    }
                }
            }

            if (result.owaspFindings.isNotEmpty()) {
                item {
                    HorizontalDivider(color = SentinelColors.DividerHairline)
                    Spacer(Modifier.height(SentinelSpacing.sm))
                    Text("OWASP MASTG V2.0.0 (${result.owaspFindings.size})", style = MaterialTheme.typography.labelMedium, color = SentinelColors.SignalBlue)
                    Spacer(Modifier.height(SentinelSpacing.sm))
                    result.owaspFindings.forEach { f ->
                        Text("• $f", style = MaterialTheme.typography.bodyMedium, color = SentinelColors.TextPrimary)
                    }
                }
            }

            if (result.declaredPermissions.isNotEmpty()) {
                item {
                    HorizontalDivider(color = SentinelColors.DividerHairline)
                    Spacer(Modifier.height(SentinelSpacing.sm))
                    Text("QUYỀN KHAI BÁO (${result.declaredPermissions.size})", style = MaterialTheme.typography.labelMedium, color = SentinelColors.TextSecondary)
                    Spacer(Modifier.height(SentinelSpacing.sm))
                    result.declaredPermissions.take(25).forEach { p ->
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
                color = SentinelColors.SurfaceElevated,
                size = size,
                cornerRadius = CornerRadius(3.dp.toPx(), 3.dp.toPx())
            )
            drawRoundRect(
                color = barColor,
                size = Size(size.width * ratio, size.height),
                cornerRadius = CornerRadius(3.dp.toPx(), 3.dp.toPx())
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

// ── TAB 4: SYSTEM POSTURE CHECKLIST & SETTINGS ───────────────────────────────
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
        contentPadding = PaddingValues(horizontal = SentinelSpacing.lg, vertical = SentinelSpacing.lg),
        verticalArrangement = Arrangement.spacedBy(0.dp)
    ) {
        item {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Column {
                    Text("Hệ thống", style = MaterialTheme.typography.titleLarge, color = SentinelColors.TextPrimary)
                    Text(
                        text = "Điểm tư thế thiết bị: ${report.score}/100",
                        style = MaterialTheme.typography.labelMedium,
                        fontFamily = FontFamily.Monospace,
                        color = SentinelColors.TextSecondary
                    )
                }
                IconButton(onClick = onRefresh, modifier = Modifier.size(48.dp)) {
                    Icon(Icons.Rounded.Refresh, contentDescription = "Kiểm tra lại", tint = SentinelColors.SignalEmerald)
                }
            }
            Spacer(Modifier.height(SentinelSpacing.md))
            Text("KIỂM TRA AN NINH THIẾT BỊ", style = MaterialTheme.typography.labelMedium, color = SentinelColors.TextSecondary)
            Spacer(Modifier.height(SentinelSpacing.xs))
            HorizontalDivider(color = SentinelColors.DividerHairline)
        }

        items(report.checks, key = { it.title }) { item ->
            val color = if (item.passed) SentinelColors.SignalEmerald else SentinelColors.SignalAmber
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(vertical = SentinelSpacing.md),
                verticalAlignment = Alignment.Top
            ) {
                Icon(
                    imageVector = if (item.passed) Icons.Rounded.Check else Icons.Rounded.WarningAmber,
                    contentDescription = if (item.passed) "Đạt" else "Cảnh báo",
                    tint = color,
                    modifier = Modifier.size(18.dp).padding(top = 2.dp)
                )
                Spacer(Modifier.width(SentinelSpacing.md))
                Column(Modifier.weight(1f)) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween
                    ) {
                        Text(item.title, style = MaterialTheme.typography.bodyMedium, fontWeight = FontWeight.SemiBold, color = SentinelColors.TextPrimary, modifier = Modifier.weight(1f))
                        Text(item.status, style = MaterialTheme.typography.labelMedium, color = color, fontFamily = FontFamily.Monospace)
                    }
                    Spacer(Modifier.height(2.dp))
                    Text(item.detail, style = MaterialTheme.typography.labelMedium, color = SentinelColors.TextSecondary)
                }
            }
            HorizontalDivider(color = SentinelColors.DividerHairline)
        }

        item {
            Spacer(Modifier.height(SentinelSpacing.xl))
            Text("CẤU HÌNH VIRUSTOTAL API", style = MaterialTheme.typography.labelMedium, color = SentinelColors.TextSecondary)
            Spacer(Modifier.height(SentinelSpacing.sm))
            OutlinedTextField(
                value = apiKey,
                onValueChange = {
                    apiKey = it
                    savedMsg = false
                },
                label = { Text("API Key (tùy chọn)", style = MaterialTheme.typography.labelMedium) },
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
                colors = OutlinedTextFieldDefaults.colors(
                    focusedBorderColor = SentinelColors.SignalEmerald,
                    unfocusedBorderColor = SentinelColors.DividerHairline,
                    focusedTextColor = SentinelColors.TextPrimary,
                    unfocusedTextColor = SentinelColors.TextPrimary
                ),
                modifier = Modifier.fillMaxWidth()
            )
            Spacer(Modifier.height(SentinelSpacing.sm))
            Button(
                onClick = {
                    prefs.virusTotalApiKey = apiKey
                    savedMsg = true
                },
                shape = MaterialTheme.shapes.medium,
                modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp)
            ) {
                Text("Lưu API Key cục bộ")
            }
            if (savedMsg) {
                Spacer(Modifier.height(SentinelSpacing.xs))
                Text("Đã lưu khóa an toàn trên thiết bị.", style = MaterialTheme.typography.labelMedium, color = SentinelColors.SignalEmerald)
            }

            Spacer(Modifier.height(SentinelSpacing.xl))
            HorizontalDivider(color = SentinelColors.DividerHairline)
            Spacer(Modifier.height(SentinelSpacing.lg))
            GeminiConfigSection(prefs = prefs)
            Spacer(Modifier.height(SentinelSpacing.xl))
            HorizontalDivider(color = SentinelColors.DividerHairline)
            Spacer(Modifier.height(SentinelSpacing.lg))
            RemoteIocConfigSection(prefs = prefs)
            Spacer(Modifier.height(SentinelSpacing.xl))
            HorizontalDivider(color = SentinelColors.DividerHairline)
            Spacer(Modifier.height(SentinelSpacing.lg))
            AppUpdateSection()
        }
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun AiAgentSection(
    report: AgentReport?,
    steps: List<AgentStep>,
    isRunning: Boolean,
    buttonLabel: String,
    onRun: () -> Unit,
    onAction: (AgentAction) -> Unit
) {
    Column(
        modifier = Modifier
            .fillMaxWidth()
            .liquidGlassSurface(
                shape = MaterialTheme.shapes.large,
                accentTint = SentinelColors.SignalBlue,
                topAlpha = 0.15f,
                bottomAlpha = 0.05f,
                strongRim = true
            )
            .glassShimmer(active = isRunning, durationMs = 2200, intensity = 0.12f)
            .animateContentSize(animationSpec = tween(durationMillis = 260))
            .padding(SentinelSpacing.md),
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
                    text = "AI SECURITY AGENT",
                    style = MaterialTheme.typography.labelMedium,
                    color = SentinelColors.SignalBlue,
                    fontFamily = FontFamily.Monospace
                )
            }
            if (report != null) {
                Text(
                    text = report.engineMode,
                    style = MaterialTheme.typography.labelMedium,
                    color = SentinelColors.TextSecondary,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis
                )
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
                text = if (isRunning) "Agent đang quét & suy luận..." else buttonLabel,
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
            HorizontalDivider(color = SentinelColors.DividerHairline)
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
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun GeminiConfigSection(prefs: SentinelPrefs) {
    var geminiKey by remember { mutableStateOf(prefs.geminiApiKey) }
    var thinkingLevel by remember { mutableStateOf(prefs.geminiThinkingLevel) }
    var showGeminiKey by remember { mutableStateOf(false) }
    var savedGemini by remember { mutableStateOf(false) }

    Column(verticalArrangement = Arrangement.spacedBy(SentinelSpacing.sm)) {
        Text("CẤU HÌNH GEMINI AI AGENT API", style = MaterialTheme.typography.labelMedium, color = SentinelColors.TextSecondary)
        Text(
            text = "Tùy chọn: để trống vẫn chạy Offline Expert Agent cục bộ. Khi nhập key, app dùng ${SentinelPrefs.DEFAULT_GEMINI_MODEL} với mức suy luận $thinkingLevel.",
            style = MaterialTheme.typography.labelMedium,
            color = SentinelColors.TextSecondary
        )
        FlowRow(
            horizontalArrangement = Arrangement.spacedBy(SentinelSpacing.sm),
            verticalArrangement = Arrangement.spacedBy(SentinelSpacing.xs)
        ) {
            listOf("low" to "Nhanh (low)", "medium" to "Cân bằng (medium)", "high" to "Suy luận cao (high)").forEach { (level, label) ->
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
            colors = OutlinedTextFieldDefaults.colors(
                focusedBorderColor = SentinelColors.SignalBlue,
                unfocusedBorderColor = SentinelColors.DividerHairline,
                focusedTextColor = SentinelColors.TextPrimary,
                unfocusedTextColor = SentinelColors.TextPrimary
            ),
            modifier = Modifier.fillMaxWidth()
        )
        Button(
            onClick = {
                prefs.geminiApiKey = geminiKey
                prefs.geminiModel = SentinelPrefs.DEFAULT_GEMINI_MODEL
                prefs.geminiThinkingLevel = thinkingLevel
                savedGemini = true
            },
            shape = MaterialTheme.shapes.medium,
            colors = ButtonDefaults.buttonColors(
                containerColor = SentinelColors.SignalBlue,
                contentColor = SentinelColors.BgCanvas
            ),
            modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp)
        ) {
            Text("Lưu Gemini API Key cục bộ")
        }
        if (savedGemini) {
            Text("Đã lưu Gemini API Key trên thiết bị.", style = MaterialTheme.typography.labelMedium, color = SentinelColors.SignalEmerald)
        }
    }
}

@Composable
private fun RemoteIocConfigSection(prefs: SentinelPrefs) {
    var url by remember { mutableStateOf(prefs.iocRulesUrl) }
    var savedUrl by remember { mutableStateOf(false) }

    Column(verticalArrangement = Arrangement.spacedBy(SentinelSpacing.sm)) {
        Text("NGUỒN REMOTE IOC RULES (KHÔNG CẦN BUILD APK)", style = MaterialTheme.typography.labelMedium, color = SentinelColors.TextSecondary)
        Text(
            text = "Sửa file ioc_rules.json trực tiếp trên GitHub web để app tự tải luật quét mới về.",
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
            colors = OutlinedTextFieldDefaults.colors(
                focusedBorderColor = SentinelColors.SignalEmerald,
                unfocusedBorderColor = SentinelColors.DividerHairline,
                focusedTextColor = SentinelColors.TextPrimary,
                unfocusedTextColor = SentinelColors.TextPrimary
            ),
            modifier = Modifier.fillMaxWidth()
        )
        Button(
            onClick = {
                prefs.iocRulesUrl = url
                savedUrl = true
            },
            shape = MaterialTheme.shapes.medium,
            modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp)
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

    Column(verticalArrangement = Arrangement.spacedBy(SentinelSpacing.sm)) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically
        ) {
            Text(
                "CẬP NHẬT ỨNG DỤNG (GITHUB)",
                style = MaterialTheme.typography.labelMedium,
                color = SentinelColors.TextSecondary
            )
            Text(
                "v$currentVersion",
                style = MaterialTheme.typography.labelMedium,
                fontFamily = FontFamily.Monospace,
                color = SentinelColors.SignalBlue
            )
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
            modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp)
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
                        topAlpha = 0.14f,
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
                    modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp)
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
private fun sentinelSwitchColors() = SwitchDefaults.colors(
    checkedThumbColor = SentinelColors.OnSignalEmerald,
    checkedTrackColor = SentinelColors.SignalEmerald,
    uncheckedThumbColor = SentinelColors.TextSecondary,
    uncheckedTrackColor = SentinelColors.SurfaceElevated,
    uncheckedBorderColor = SentinelColors.DividerHairline
)

@Composable
private fun sentinelChipColors() = FilterChipDefaults.filterChipColors(
    containerColor = SentinelColors.SurfaceBar,
    selectedContainerColor = SentinelColors.SignalEmerald.copy(alpha = 0.16f),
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
    root.put("doh_enabled", dohEnabled)
    root.put("adblock_enabled", adBlockEnabled)
    root.put("adblock_feed_domains", adBlockDomainCount)
    root.put("doh_ok_count", dohStats.successCount)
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

    AlertDialog(
        onDismissRequest = { if (!isDownloading) onDismiss() },
        containerColor = SentinelColors.SurfaceElevated,
        titleContentColor = SentinelColors.TextPrimary,
        textContentColor = SentinelColors.TextSecondary,
        title = {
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
                    fontWeight = FontWeight.Bold
                )
            }
        },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(SentinelSpacing.xs)) {
                Text(
                    text = "Phiên bản hiện tại: v${info.currentVersion} → Mới: v${info.latestVersion} ($sizeMb)",
                    style = MaterialTheme.typography.labelMedium,
                    fontFamily = FontFamily.Monospace,
                    color = SentinelColors.SignalEmerald
                )
                if (info.releaseNotes.isNotBlank()) {
                    Text(
                        text = info.releaseNotes,
                        style = MaterialTheme.typography.bodySmall,
                        color = SentinelColors.TextSecondary,
                        maxLines = 6,
                        overflow = TextOverflow.Ellipsis
                    )
                } else {
                    Text(
                        text = "Bấm 'Cập nhật ngay' để tải ngầm, kiểm tra SHA-256 và cài đè trực tiếp không cần mở GitHub.",
                        style = MaterialTheme.typography.bodySmall,
                        color = SentinelColors.TextSecondary
                    )
                }

                if (isDownloading) {
                    Spacer(Modifier.height(4.dp))
                    LinearProgressIndicator(
                        progress = { downloadProgress / 100f },
                        modifier = Modifier.fillMaxWidth(),
                        color = SentinelColors.SignalEmerald,
                        trackColor = SentinelColors.SurfaceBar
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
            }
        },
        confirmButton = {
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
                colors = ButtonDefaults.buttonColors(containerColor = SentinelColors.SignalEmerald, contentColor = SentinelColors.OnSignalEmerald)
            ) {
                Text(
                    if (readyApk != null && readyApk.exists()) "Cài đặt v${info.latestVersion}"
                    else "Cập nhật ngay"
                )
            }
        },
        dismissButton = {
            Row(horizontalArrangement = Arrangement.spacedBy(4.dp)) {
                TextButton(onClick = onSkipVersion, enabled = !isDownloading) {
                    Text("Bỏ qua bản này", color = SentinelColors.TextSecondary)
                }
                TextButton(onClick = onDismiss, enabled = !isDownloading) {
                    Text("Để sau")
                }
            }
        }
    )
}
