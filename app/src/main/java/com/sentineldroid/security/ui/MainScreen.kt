package com.sentineldroid.security.ui

import android.content.Intent
import androidx.compose.animation.AnimatedContent
import androidx.compose.animation.core.tween
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.animation.slideInVertically
import androidx.compose.animation.togetherWith
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.padding
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Apps
import androidx.compose.material.icons.rounded.Dns
import androidx.compose.material.icons.rounded.FileOpen
import androidx.compose.material.icons.rounded.Policy
import androidx.compose.material.icons.rounded.Shield
import androidx.compose.material3.Scaffold
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import com.sentineldroid.security.BuildConfig
import com.sentineldroid.security.ai.AgentAction
import com.sentineldroid.security.ai.AgentActionType
import com.sentineldroid.security.ai.AgentReport
import com.sentineldroid.security.ai.AgentStep
import com.sentineldroid.security.ai.AiChatTurn
import com.sentineldroid.security.data.SentinelPrefs
import com.sentineldroid.security.posture.PostureReport
import com.sentineldroid.security.scanner.AuditedApp
import com.sentineldroid.security.scanner.FileScanResult
import com.sentineldroid.security.scanner.SignatureDbStats
import com.sentineldroid.security.ui.components.AppUpdateDialog
import com.sentineldroid.security.ui.components.buildJsonReport
import com.sentineldroid.security.ui.screens.AppsScreen
import com.sentineldroid.security.ui.screens.FirewallScreen
import com.sentineldroid.security.ui.screens.OverviewScreen
import com.sentineldroid.security.ui.screens.ScannerScreen
import com.sentineldroid.security.ui.screens.SystemScreen
import com.sentineldroid.security.ui.theme.LiquidDockTab
import com.sentineldroid.security.ui.theme.LiquidGlassBackdrop
import com.sentineldroid.security.ui.theme.LiquidGlassDock
import com.sentineldroid.security.ui.theme.SentinelBootSplash
import com.sentineldroid.security.updater.AppUpdater
import com.sentineldroid.security.updater.UpdateInfo
import com.sentineldroid.security.vpn.DohBenchmarkItem
import com.sentineldroid.security.vpn.DohStats
import com.sentineldroid.security.vpn.FirewallUiState
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

@Composable
fun MainScreen(
    firewallState: FirewallUiState,
    dohStats: DohStats,
    postureReport: PostureReport,
    auditedApps: List<AuditedApp>,
    isAuditingApps: Boolean,
    auditSystemApps: Boolean,
    onToggleAuditSystemApps: (Boolean) -> Unit,
    isBatchScanning: Boolean,
    batchProgress: Float,
    batchSummaryMsg: String?,
    onBatchScanRisky: () -> Unit,
    fileScanResult: FileScanResult?,
    isScanningFile: Boolean,
    isCheckingVt: Boolean,
    feedDomainCount: Int,
    feedLastUpdated: String,
    lastFeedDelta: Int,
    isUpdatingFeeds: Boolean,
    feedStatusMsg: String?,
    dohEnabled: Boolean,
    dohStrictMode: Boolean,
    blockAnyQueries: Boolean,
    dnsRebindProtection: Boolean,
    cnameUnmasking: Boolean,
    adBlockEnabled: Boolean,
    blockTrackerTelemetry: Boolean,
    blockSocialTrackers: Boolean,
    familySafeShield: Boolean,
    strictAdBlock: Boolean,
    zeroIpBlockResponse: Boolean,
    ipv6VpnEnabled: Boolean,
    autoStartOnBoot: Boolean,
    adBlockDomainCount: Int,
    lifetimeBlockedTotal: Long,
    autoUpdateFeeds: Boolean,
    autoUpdateWifiOnly: Boolean,
    isAutoUpdateScheduled: Boolean,
    isTestingDoh: Boolean,
    dohBenchmarkMsg: String?,
    dohBenchmarkRanking: List<DohBenchmarkItem>,
    onBenchmarkDoh: () -> Unit,
    onBenchmarkAllDoh: () -> Unit,
    prefs: SentinelPrefs,
    onToggleVpn: () -> Unit,
    onPauseResumeAds: () -> Unit,
    onAutoHardenAll: () -> Unit,
    onReloadVpn: () -> Unit,
    onToggleDoh: (Boolean) -> Unit,
    onToggleDohStrict: (Boolean) -> Unit,
    onToggleBlockAny: (Boolean) -> Unit,
    onToggleDnsRebind: (Boolean) -> Unit,
    onToggleCnameUnmasking: (Boolean) -> Unit,
    onToggleAdBlock: (Boolean) -> Unit,
    onToggleTrackerTelemetry: (Boolean) -> Unit,
    onToggleSocialTrackers: (Boolean) -> Unit,
    onToggleFamilySafe: (Boolean) -> Unit,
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
    chatHistory: List<AiChatTurn>,
    isAskingAi: Boolean,
    onAskAiQuestion: (String) -> Unit,
    onClearChat: () -> Unit,
    onRunAiAgent: (FileScanResult?) -> Unit,
    onExecuteAgentAction: (AgentAction, () -> Unit) -> Unit,
    onBlockApkDomains: (List<String>) -> Unit,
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

    val dockTabs = remember(firewallState.isRunning) {
        listOf(
            LiquidDockTab(0, "Tổng quan", Icons.Rounded.Shield),
            LiquidDockTab(1, "Tường lửa", Icons.Rounded.Dns, showLiveDot = firewallState.isRunning),
            LiquidDockTab(2, "Ứng dụng", Icons.Rounded.Apps),
            LiquidDockTab(3, "Quét file", Icons.Rounded.FileOpen),
            LiquidDockTab(4, "Hệ thống", Icons.Rounded.Policy)
        )
    }

    Box(modifier = Modifier.fillMaxSize()) {
        LiquidGlassBackdrop(
            armed = firewallState.isRunning,
            aiActive = isAgentRunning || isAskingAi
        ) {
            Scaffold(
                containerColor = Color.Transparent,
                bottomBar = {
                    LiquidGlassDock(
                        tabs = dockTabs,
                        selectedIndex = selectedTab,
                        armed = firewallState.isRunning,
                        onSelect = { selectedTab = it }
                    )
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
                                slideInVertically(animationSpec = tween(220)) { it / 26 }) togetherWith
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
                            0 -> OverviewScreen(
                                firewallState = firewallState,
                                dohEnabled = dohEnabled,
                                dohStrictMode = dohStrictMode,
                                adBlockEnabled = adBlockEnabled,
                                ipv6VpnEnabled = ipv6VpnEnabled,
                                adBlockDomainCount = adBlockDomainCount,
                                lifetimeBlockedTotal = lifetimeBlockedTotal,
                                postureReport = postureReport,
                                auditedApps = auditedApps,
                                feedDomainCount = feedDomainCount,
                                agentReport = agentReport,
                                agentSteps = agentSteps,
                                isAgentRunning = isAgentRunning,
                                chatHistory = chatHistory,
                                isAskingAi = isAskingAi,
                                onAskAiQuestion = onAskAiQuestion,
                                onClearChat = onClearChat,
                                onRunAiAgent = { onRunAiAgent(fileScanResult) },
                                onExecuteAgentAction = handleAction,
                                onToggleVpn = onToggleVpn,
                                onToggleDoh = onToggleDoh,
                                onToggleAdBlock = onToggleAdBlock,
                                onPauseResumeAds = onPauseResumeAds,
                                onAutoHardenAll = onAutoHardenAll,
                                onRefreshAll = onRefreshAll,
                                onNavigateTab = { selectedTab = it },
                                onExportReport = {
                                    val json = buildJsonReport(
                                        fw = firewallState,
                                        dohStats = dohStats,
                                        dohEnabled = dohEnabled,
                                        dohStrictMode = dohStrictMode,
                                        adBlockEnabled = adBlockEnabled,
                                        adBlockDomainCount = adBlockDomainCount,
                                        autoUpdateFeeds = autoUpdateFeeds,
                                        autoUpdateWifiOnly = autoUpdateWifiOnly,
                                        posture = postureReport,
                                        apps = auditedApps,
                                        feedDomainCount = feedDomainCount
                                    )
                                    val share = Intent(Intent.ACTION_SEND).apply {
                                        type = "text/plain"
                                        putExtra(Intent.EXTRA_SUBJECT, "SentinelDroid v12 Security Report")
                                        putExtra(Intent.EXTRA_TEXT, json)
                                    }
                                    context.startActivity(Intent.createChooser(share, "Xuất báo cáo JSON"))
                                }
                            )
                            1 -> FirewallScreen(
                                firewallState = firewallState,
                                dohStats = dohStats,
                                auditedApps = auditedApps,
                                feedDomainCount = feedDomainCount,
                                feedLastUpdated = feedLastUpdated,
                                lastFeedDelta = lastFeedDelta,
                                isUpdatingFeeds = isUpdatingFeeds,
                                feedStatusMsg = feedStatusMsg,
                                dohEnabled = dohEnabled,
                                dohStrictMode = dohStrictMode,
                                blockAnyQueries = blockAnyQueries,
                                dnsRebindProtection = dnsRebindProtection,
                                cnameUnmasking = cnameUnmasking,
                                adBlockEnabled = adBlockEnabled,
                                blockTrackerTelemetry = blockTrackerTelemetry,
                                blockSocialTrackers = blockSocialTrackers,
                                familySafeShield = familySafeShield,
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
                                dohBenchmarkRanking = dohBenchmarkRanking,
                                onBenchmarkDoh = onBenchmarkDoh,
                                onBenchmarkAllDoh = onBenchmarkAllDoh,
                                prefs = prefs,
                                onToggleVpn = onToggleVpn,
                                onPauseResumeAds = onPauseResumeAds,
                                onReloadVpn = onReloadVpn,
                                onToggleDoh = onToggleDoh,
                                onToggleDohStrict = onToggleDohStrict,
                                onToggleBlockAny = onToggleBlockAny,
                                onToggleDnsRebind = onToggleDnsRebind,
                                onToggleCnameUnmasking = onToggleCnameUnmasking,
                                onToggleAdBlock = onToggleAdBlock,
                                onToggleTrackerTelemetry = onToggleTrackerTelemetry,
                                onToggleSocialTrackers = onToggleSocialTrackers,
                                onToggleFamilySafe = onToggleFamilySafe,
                                onToggleStrictAdBlock = onToggleStrictAdBlock,
                                onToggleZeroIp = onToggleZeroIp,
                                onToggleIpv6Vpn = onToggleIpv6Vpn,
                                onToggleAutoStartBoot = onToggleAutoStartBoot,
                                onToggleAutoUpdate = onToggleAutoUpdate,
                                onToggleWifiOnly = onToggleWifiOnly,
                                onUpdateFeeds = onUpdateFeeds
                            )
                            2 -> AppsScreen(
                                apps = auditedApps,
                                isLoading = isAuditingApps,
                                includeSystem = auditSystemApps,
                                isBatchScanning = isBatchScanning,
                                batchProgress = batchProgress,
                                batchSummaryMsg = batchSummaryMsg,
                                onBatchScanRisky = onBatchScanRisky,
                                onToggleIncludeSystem = onToggleAuditSystemApps,
                                prefs = prefs,
                                onReloadVpn = onReloadVpn,
                                onDeepScanApp = { pkg ->
                                    onDeepScanInstalledApp(pkg) { selectedTab = 3 }
                                },
                                onRefresh = onRefreshAll
                            )
                            3 -> ScannerScreen(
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
                                chatHistory = chatHistory,
                                isAskingAi = isAskingAi,
                                onAskAiQuestion = onAskAiQuestion,
                                onClearChat = onClearChat,
                                onPickFile = onPickFile,
                                onCheckVt = onCheckVirusTotal,
                                onBlockApkDomains = onBlockApkDomains,
                                onAnalyzeWithAi = {
                                    if (fileScanResult != null) onRunAiAgent(fileScanResult)
                                },
                                onExecuteAgentAction = handleAction
                            )
                            4 -> SystemScreen(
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
