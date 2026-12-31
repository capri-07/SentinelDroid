package com.sentineldroid.security

import android.Manifest
import android.content.Intent
import android.net.Uri
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import android.provider.Settings
import android.widget.Toast
import androidx.activity.ComponentActivity
import androidx.activity.SystemBarStyle
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableFloatStateOf
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableLongStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.core.content.ContextCompat
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.lifecycle.lifecycleScope
import com.sentineldroid.security.ai.AgentAction
import com.sentineldroid.security.ai.AgentActionType
import com.sentineldroid.security.ai.AgentReport
import com.sentineldroid.security.ai.AgentStep
import com.sentineldroid.security.ai.AiChatTurn
import com.sentineldroid.security.ai.SentinelAiAgent
import com.sentineldroid.security.data.SentinelPrefs
import com.sentineldroid.security.posture.DevicePostureChecker
import com.sentineldroid.security.posture.PostureReport
import com.sentineldroid.security.scanner.ApkFileScanner
import com.sentineldroid.security.scanner.AppAuditor
import com.sentineldroid.security.scanner.AuditedApp
import com.sentineldroid.security.scanner.FileScanResult
import com.sentineldroid.security.scanner.RemoteIocUpdater
import com.sentineldroid.security.scanner.RiskLevel
import com.sentineldroid.security.scanner.SignatureDbManager
import com.sentineldroid.security.scanner.SignatureDbStats
import com.sentineldroid.security.ui.MainScreen
import com.sentineldroid.security.ui.theme.SentinelTheme
import com.sentineldroid.security.vpn.BlocklistUpdater
import com.sentineldroid.security.vpn.DnsCache
import com.sentineldroid.security.vpn.DoHResolver
import com.sentineldroid.security.vpn.DohBenchmarkItem
import com.sentineldroid.security.vpn.FeedUpdateScheduler
import com.sentineldroid.security.vpn.FirewallState
import com.sentineldroid.security.vpn.SentinelVpnService
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

class MainActivity : ComponentActivity() {

    private lateinit var prefs: SentinelPrefs
    private var postureReport by mutableStateOf(PostureReport(100, emptyList(), 0))
    private var auditedApps by mutableStateOf<List<AuditedApp>>(emptyList())
    private var isAuditingApps by mutableStateOf(true)
    private var auditSystemApps by mutableStateOf(false)
    private var isBatchScanning by mutableStateOf(false)
    private var batchProgress by mutableFloatStateOf(0f)
    private var batchSummaryMsg by mutableStateOf<String?>(null)

    private var fileScanResult by mutableStateOf<FileScanResult?>(null)
    private var isScanningFile by mutableStateOf(false)
    private var isCheckingVt by mutableStateOf(false)

    private var feedDomainCount by mutableIntStateOf(0)
    private var feedLastUpdated by mutableStateOf("Chưa cập nhật")
    private var lastFeedDelta by mutableIntStateOf(0)
    private var isUpdatingFeeds by mutableStateOf(false)
    private var feedStatusMsg by mutableStateOf<String?>(null)

    private var dohEnabled by mutableStateOf(true)
    private var dohStrictMode by mutableStateOf(false)
    private var blockAnyQueries by mutableStateOf(true)
    private var dnsRebindProtection by mutableStateOf(true)
    private var cnameUnmasking by mutableStateOf(true)
    private var adBlockEnabled by mutableStateOf(true)
    private var blockTrackerTelemetry by mutableStateOf(true)
    private var blockSocialTrackers by mutableStateOf(false)
    private var familySafeShield by mutableStateOf(false)
    private var strictAdBlock by mutableStateOf(false)
    private var zeroIpBlockResponse by mutableStateOf(true)
    private var ipv6VpnEnabled by mutableStateOf(true)
    private var autoStartOnBoot by mutableStateOf(false)
    private var adBlockDomainCount by mutableIntStateOf(0)
    private var lifetimeBlockedTotal by mutableLongStateOf(0L)
    private var autoUpdateFeeds by mutableStateOf(true)
    private var autoUpdateWifiOnly by mutableStateOf(false)
    private var isAutoUpdateScheduled by mutableStateOf(false)

    private var isTestingDoh by mutableStateOf(false)
    private var dohBenchmarkMsg by mutableStateOf<String?>(null)
    private var dohBenchmarkRanking by mutableStateOf<List<DohBenchmarkItem>>(emptyList())

    private var agentReport by mutableStateOf<AgentReport?>(null)
    private var agentSteps by mutableStateOf<List<AgentStep>>(emptyList())
    private var isAgentRunning by mutableStateOf(false)
    private var chatHistory by mutableStateOf<List<AiChatTurn>>(emptyList())
    private var isAskingAi by mutableStateOf(false)

    private var iocRuleCount by mutableIntStateOf(72)
    private var iocRulesUpdated by mutableStateOf("Mặc định (72 luật)")
    private var isUpdatingIoc by mutableStateOf(false)
    private var iocStatusMsg by mutableStateOf<String?>(null)
    private var isUpdatingBloom by mutableStateOf(false)
    private var bloomStatusMsg by mutableStateOf<String?>(null)
    private var dbStats by mutableStateOf(SignatureDbStats(0, 0L, 0L, 0L))

    private val vpnPermissionLauncher = registerForActivityResult(
        ActivityResultContracts.StartActivityForResult()
    ) { result ->
        if (result.resultCode == RESULT_OK) {
            startVpnService()
        }
    }

    private val notificationPermissionLauncher = registerForActivityResult(
        ActivityResultContracts.RequestPermission()
    ) { }

    private val filePickerLauncher = registerForActivityResult(
        ActivityResultContracts.OpenDocument()
    ) { uri ->
        if (uri != null) {
            isScanningFile = true
            lifecycleScope.launch {
                val res = withContext(Dispatchers.IO) {
                    ApkFileScanner.scanUri(this@MainActivity, uri)
                }
                fileScanResult = res
                isScanningFile = false
            }
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge(
            statusBarStyle = SystemBarStyle.dark(android.graphics.Color.TRANSPARENT),
            navigationBarStyle = SystemBarStyle.dark(android.graphics.Color.TRANSPARENT)
        )
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            window.isNavigationBarContrastEnforced = false
        }
        prefs = SentinelPrefs(this)
        loadPrefsIntoState()

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            notificationPermissionLauncher.launch(Manifest.permission.POST_NOTIFICATIONS)
        }

        if (autoUpdateFeeds) {
            isAutoUpdateScheduled = FeedUpdateScheduler.schedule(this, autoUpdateWifiOnly)
        } else {
            FeedUpdateScheduler.cancel(this)
            isAutoUpdateScheduled = false
        }

        lifecycleScope.launch {
            withContext(Dispatchers.IO) {
                SignatureDbManager.loadCached(this@MainActivity)
            }
            val iocLoaded = withContext(Dispatchers.IO) {
                RemoteIocUpdater.loadCachedRules(this@MainActivity)
            }
            iocRuleCount = iocLoaded
            prefs.iocRuleCount = iocLoaded

            val loaded = withContext(Dispatchers.IO) {
                BlocklistUpdater.loadCachedDomains(this@MainActivity)
            }
            if (loaded > 0) {
                feedDomainCount = loaded
                prefs.feedDomainCount = loaded
            }
            val adLoaded = withContext(Dispatchers.IO) {
                BlocklistUpdater.loadCachedAdDomains(this@MainActivity)
            }
            if (adLoaded > 0) {
                adBlockDomainCount = adLoaded
                prefs.adBlockDomainCount = adLoaded
            }
            dbStats = withContext(Dispatchers.IO) { SignatureDbManager.getStorageStats(this@MainActivity) }
        }

        refreshAll()
        maybeHandleTileAutoStart(intent)

        setContent {
            SentinelTheme {
                val fwState by FirewallState.state.collectAsStateWithLifecycle()
                val dohStats by DoHResolver.stats.collectAsStateWithLifecycle()
                MainScreen(
                    firewallState = fwState,
                    dohStats = dohStats,
                    postureReport = postureReport,
                    auditedApps = auditedApps,
                    isAuditingApps = isAuditingApps,
                    auditSystemApps = auditSystemApps,
                    onToggleAuditSystemApps = { enabled ->
                        auditSystemApps = enabled
                        prefs.auditSystemApps = enabled
                        refreshAll()
                    },
                    isBatchScanning = isBatchScanning,
                    batchProgress = batchProgress,
                    batchSummaryMsg = batchSummaryMsg,
                    onBatchScanRisky = { batchDeepScanRiskyApps() },
                    fileScanResult = fileScanResult,
                    isScanningFile = isScanningFile,
                    isCheckingVt = isCheckingVt,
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
                    lifetimeBlockedTotal = lifetimeBlockedTotal + fwState.blockedQueries,
                    autoUpdateFeeds = autoUpdateFeeds,
                    autoUpdateWifiOnly = autoUpdateWifiOnly,
                    isAutoUpdateScheduled = isAutoUpdateScheduled,
                    isTestingDoh = isTestingDoh,
                    dohBenchmarkMsg = dohBenchmarkMsg,
                    dohBenchmarkRanking = dohBenchmarkRanking,
                    onBenchmarkDoh = { benchmarkDoh() },
                    onBenchmarkAllDoh = { benchmarkAllDoh() },
                    prefs = prefs,
                    onToggleVpn = { toggleVpn() },
                    onPauseResumeAds = { pauseOrResumeAdFiltering() },
                    onAutoHardenAll = { autoHardenAll() },
                    onReloadVpn = { reloadVpnIfRunning() },
                    onToggleDoh = { enabled ->
                        dohEnabled = enabled
                        prefs.dohEnabled = enabled
                    },
                    onToggleDohStrict = { enabled ->
                        dohStrictMode = enabled
                        prefs.dohStrictMode = enabled
                    },
                    onToggleBlockAny = { enabled ->
                        blockAnyQueries = enabled
                        prefs.blockAnyQueries = enabled
                    },
                    onToggleDnsRebind = { enabled ->
                        dnsRebindProtection = enabled
                        prefs.dnsRebindProtection = enabled
                        DnsCache.clear()
                    },
                    onToggleCnameUnmasking = { enabled ->
                        cnameUnmasking = enabled
                        prefs.cnameUnmasking = enabled
                        DnsCache.clear()
                    },
                    onToggleAdBlock = { enabled ->
                        adBlockEnabled = enabled
                        prefs.adBlockEnabled = enabled
                        DnsCache.clear()
                    },
                    onToggleTrackerTelemetry = { enabled ->
                        blockTrackerTelemetry = enabled
                        prefs.blockTrackerTelemetry = enabled
                        DnsCache.clear()
                    },
                    onToggleSocialTrackers = { enabled ->
                        blockSocialTrackers = enabled
                        prefs.blockSocialTrackers = enabled
                        DnsCache.clear()
                    },
                    onToggleFamilySafe = { enabled ->
                        familySafeShield = enabled
                        prefs.familySafeShield = enabled
                        DnsCache.clear()
                    },
                    onToggleStrictAdBlock = { enabled ->
                        strictAdBlock = enabled
                        prefs.strictAdBlock = enabled
                        DnsCache.clear()
                    },
                    onToggleZeroIp = { enabled ->
                        zeroIpBlockResponse = enabled
                        prefs.zeroIpBlockResponse = enabled
                    },
                    onToggleIpv6Vpn = { enabled ->
                        ipv6VpnEnabled = enabled
                        prefs.ipv6VpnEnabled = enabled
                        reloadVpnIfRunning()
                    },
                    onToggleAutoStartBoot = { enabled ->
                        autoStartOnBoot = enabled
                        prefs.autoStartOnBoot = enabled
                    },
                    onToggleAutoUpdate = { enabled ->
                        autoUpdateFeeds = enabled
                        prefs.autoUpdateFeeds = enabled
                        if (enabled) {
                            isAutoUpdateScheduled = FeedUpdateScheduler.schedule(this@MainActivity, autoUpdateWifiOnly)
                        } else {
                            FeedUpdateScheduler.cancel(this@MainActivity)
                            isAutoUpdateScheduled = false
                        }
                    },
                    onToggleWifiOnly = { wifiOnly ->
                        autoUpdateWifiOnly = wifiOnly
                        prefs.autoUpdateWifiOnly = wifiOnly
                        if (autoUpdateFeeds) {
                            isAutoUpdateScheduled = FeedUpdateScheduler.schedule(this@MainActivity, wifiOnly)
                        }
                    },
                    onRefreshAll = { refreshAll() },
                    onUpdateFeeds = { updateThreatFeeds() },
                    agentReport = agentReport,
                    agentSteps = agentSteps,
                    isAgentRunning = isAgentRunning,
                    chatHistory = chatHistory,
                    isAskingAi = isAskingAi,
                    onAskAiQuestion = { q -> askAiQuestion(q) },
                    onClearChat = { chatHistory = emptyList() },
                    onRunAiAgent = { targetFile -> runSecurityAgent(targetFile) },
                    onExecuteAgentAction = { action, navigateToScanner ->
                        handleAgentAction(action, navigateToScanner)
                    },
                    onBlockApkDomains = { domains -> blockApkDomains(domains) },
                    dbStats = dbStats,
                    iocRuleCount = iocRuleCount,
                    iocRulesUpdated = iocRulesUpdated,
                    isUpdatingIoc = isUpdatingIoc,
                    iocStatusMsg = iocStatusMsg,
                    onUpdateIocRules = { updateIocRules() },
                    isUpdatingBloom = isUpdatingBloom,
                    bloomStatusMsg = bloomStatusMsg,
                    onUpdateBloomDb = { updateBloomDb() },
                    onPickFile = { filePickerLauncher.launch(arrayOf("*/*")) },
                    onDeepScanInstalledApp = { pkg, onReady ->
                        deepScanInstalledApp(pkg, onReady)
                    },
                    onCheckVirusTotal = { checkVirusTotal() }
                )
            }
        }
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        maybeHandleTileAutoStart(intent)
    }

    override fun onResume() {
        super.onResume()
        lifetimeBlockedTotal = prefs.lifetimeBlockedTotal
    }

    private fun loadPrefsIntoState() {
        feedDomainCount = prefs.feedDomainCount
        feedLastUpdated = prefs.feedLastUpdated
        lastFeedDelta = prefs.lastFeedDelta
        dohEnabled = prefs.dohEnabled
        dohStrictMode = prefs.dohStrictMode
        blockAnyQueries = prefs.blockAnyQueries
        dnsRebindProtection = prefs.dnsRebindProtection
        cnameUnmasking = prefs.cnameUnmasking
        adBlockEnabled = prefs.adBlockEnabled
        blockTrackerTelemetry = prefs.blockTrackerTelemetry
        blockSocialTrackers = prefs.blockSocialTrackers
        familySafeShield = prefs.familySafeShield
        strictAdBlock = prefs.strictAdBlock
        zeroIpBlockResponse = prefs.zeroIpBlockResponse
        ipv6VpnEnabled = prefs.ipv6VpnEnabled
        autoStartOnBoot = prefs.autoStartOnBoot
        auditSystemApps = prefs.auditSystemApps
        adBlockDomainCount = prefs.adBlockDomainCount
        lifetimeBlockedTotal = prefs.lifetimeBlockedTotal
        autoUpdateFeeds = prefs.autoUpdateFeeds
        autoUpdateWifiOnly = prefs.autoUpdateWifiOnly
        iocRuleCount = prefs.iocRuleCount
        iocRulesUpdated = prefs.iocRulesUpdated
    }

    private fun maybeHandleTileAutoStart(intent: Intent?) {
        if (intent?.getBooleanExtra(EXTRA_AUTO_START_VPN, false) == true) {
            intent.removeExtra(EXTRA_AUTO_START_VPN)
            if (!FirewallState.state.value.isRunning) {
                toggleVpn()
            }
        }
    }

    private fun toggleVpn() {
        if (FirewallState.state.value.isRunning) {
            val stopIntent = Intent(this, SentinelVpnService::class.java).apply {
                action = SentinelVpnService.ACTION_STOP
            }
            startService(stopIntent)
        } else {
            val prepareIntent = VpnService.prepare(this)
            if (prepareIntent != null) {
                vpnPermissionLauncher.launch(prepareIntent)
            } else {
                startVpnService()
            }
        }
    }

    private fun pauseOrResumeAdFiltering() {
        if (!FirewallState.state.value.isRunning) return
        val action = if (FirewallState.state.value.isFilteringPaused) {
            SentinelVpnService.ACTION_RESUME
        } else {
            SentinelVpnService.ACTION_PAUSE_5M
        }
        val intent = Intent(this, SentinelVpnService::class.java).apply {
            this.action = action
        }
        ContextCompat.startForegroundService(this, intent)
    }

    private fun autoHardenAll() {
        dohEnabled = true; prefs.dohEnabled = true
        cnameUnmasking = true; prefs.cnameUnmasking = true
        dnsRebindProtection = true; prefs.dnsRebindProtection = true
        blockAnyQueries = true; prefs.blockAnyQueries = true
        adBlockEnabled = true; prefs.adBlockEnabled = true
        blockTrackerTelemetry = true; prefs.blockTrackerTelemetry = true
        zeroIpBlockResponse = true; prefs.zeroIpBlockResponse = true
        ipv6VpnEnabled = true; prefs.ipv6VpnEnabled = true
        DnsCache.clear()
        if (!FirewallState.state.value.isRunning) {
            toggleVpn()
        }
        if (feedDomainCount == 0 || adBlockDomainCount == 0) {
            updateThreatFeeds()
        }
        Toast.makeText(this, "Đã kích hoạt trọn bộ lá chắn bảo vệ tối đa!", Toast.LENGTH_SHORT).show()
    }

    private fun blockApkDomains(domains: List<String>) {
        if (domains.isEmpty()) return
        val added = prefs.bulkAddCustomBlocked(domains.joinToString("\n"))
        DnsCache.clear()
        if (added > 0) {
            Toast.makeText(this, "Đã chặn thêm $added tên miền khả nghi trên VPN", Toast.LENGTH_SHORT).show()
        }
    }

    private fun startVpnService() {
        val intent = Intent(this, SentinelVpnService::class.java).apply {
            action = SentinelVpnService.ACTION_START
        }
        ContextCompat.startForegroundService(this, intent)
    }

    private fun reloadVpnIfRunning() {
        if (!FirewallState.state.value.isRunning) return
        val intent = Intent(this, SentinelVpnService::class.java).apply {
            action = SentinelVpnService.ACTION_RELOAD
        }
        ContextCompat.startForegroundService(this, intent)
    }

    private fun benchmarkDoh() {
        if (isTestingDoh) return
        isTestingDoh = true
        val endpoint = prefs.activeDohEndpoint()
        dohBenchmarkMsg = "Đang đo độ trễ TLS + RFC 8484 tới $endpoint..."
        lifecycleScope.launch {
            val (_, msg) = withContext(Dispatchers.IO) {
                DoHResolver.benchmarkEndpoint(endpoint)
            }
            dohBenchmarkMsg = msg
            isTestingDoh = false
        }
    }

    private fun benchmarkAllDoh() {
        if (isTestingDoh) return
        isTestingDoh = true
        dohBenchmarkMsg = "Đang đo song song ${SentinelPrefs.DNS_PRESETS.size} máy chủ DoH..."
        lifecycleScope.launch {
            val results = withContext(Dispatchers.IO) {
                DoHResolver.benchmarkAllEndpoints()
            }
            dohBenchmarkRanking = results
            val best = results.firstOrNull { it.success }
            dohBenchmarkMsg = if (best != null) {
                val secTag = if (best.dnssecSupported) " • DNSSEC" else ""
                "Nhanh nhất: ${best.label} (${best.latencyMs}ms$secTag)"
            } else {
                "Không kết nối được máy chủ DoH nào — kiểm tra mạng."
            }
            isTestingDoh = false
        }
    }

    private fun refreshAll() {
        isAuditingApps = true
        val includeSys = prefs.auditSystemApps
        lifecycleScope.launch {
            val posture = withContext(Dispatchers.IO) {
                DevicePostureChecker.runChecks(this@MainActivity)
            }
            postureReport = posture

            val apps = withContext(Dispatchers.IO) {
                AppAuditor.auditInstalledApps(this@MainActivity, includeSystem = includeSys)
            }
            auditedApps = apps
            isAuditingApps = false
        }
    }

    private fun batchDeepScanRiskyApps() {
        if (isBatchScanning) return
        val targets = auditedApps.filter {
            it.isSideloaded || it.isHiddenIcon || it.isDebugCert || it.riskLevel == RiskLevel.HIGH || it.riskLevel == RiskLevel.CRITICAL
        }.take(12)
        if (targets.isEmpty()) {
            batchSummaryMsg = "Không có ứng dụng sideload hoặc rủi ro cao nào cần quét sâu."
            return
        }
        isBatchScanning = true
        batchProgress = 0f
        batchSummaryMsg = "Đang chuẩn bị quét sâu ${targets.size} ứng dụng..."
        lifecycleScope.launch {
            var worstResult: FileScanResult? = null
            var flaggedCount = 0
            for ((idx, app) in targets.withIndex()) {
                val res = withContext(Dispatchers.IO) {
                    ApkFileScanner.scanInstalledPackage(this@MainActivity, app.packageName)
                }
                if (res != null) {
                    if (res.riskLevel == RiskLevel.HIGH || res.riskLevel == RiskLevel.CRITICAL || res.signatureHit != null) {
                        flaggedCount++
                    }
                    if (worstResult == null || res.riskScore > worstResult.riskScore) {
                        worstResult = res
                    }
                }
                batchProgress = (idx + 1).toFloat() / targets.size.toFloat()
            }
            if (worstResult != null) {
                fileScanResult = worstResult
            }
            batchSummaryMsg = if (flaggedCount > 0) {
                "Hoàn tất ${targets.size} app: phát hiện $flaggedCount app có dấu hiệu cao (cao nhất: ${worstResult?.fileName} ${worstResult?.riskScore}/100 — mở tab Quét file để xem)."
            } else {
                "Hoàn tất quét sâu ${targets.size} app sideload/rủi ro: không phát hiện mã độc hay packer nguy hiểm."
            }
            isBatchScanning = false
        }
    }

    private fun deepScanInstalledApp(packageName: String, onNavigateToScanner: () -> Unit) {
        if (isScanningFile) return
        isScanningFile = true
        onNavigateToScanner()
        lifecycleScope.launch {
            val res = withContext(Dispatchers.IO) {
                ApkFileScanner.scanInstalledPackage(this@MainActivity, packageName)
            }
            if (res != null) {
                fileScanResult = res
            } else {
                Toast.makeText(this@MainActivity, "Không thể đọc file APK của ứng dụng này", Toast.LENGTH_SHORT).show()
            }
            isScanningFile = false
        }
    }

    private fun updateThreatFeeds() {
        if (isUpdatingFeeds) return
        isUpdatingFeeds = true
        feedStatusMsg = "Đang tải song song (GZIP) URLhaus, Phishing Army, OISD & AdGuard..."
        lifecycleScope.launch {
            val previousCount = feedDomainCount
            val strict = prefs.strictAdBlock
            val (threatRes, adRes) = withContext(Dispatchers.IO) {
                coroutineScope {
                    val tJob = async { BlocklistUpdater.downloadAndInstall(this@MainActivity) }
                    val aJob = async { BlocklistUpdater.downloadAndInstallAdBlock(this@MainActivity, strictMode = strict) }
                    Pair(tJob.await(), aJob.await())
                }
            }
            val stamp = SimpleDateFormat("dd/MM HH:mm", Locale.US).format(Date())
            if (threatRes.success) {
                val delta = threatRes.domainCount - previousCount
                feedDomainCount = threatRes.domainCount
                feedLastUpdated = stamp
                lastFeedDelta = delta
                prefs.feedDomainCount = threatRes.domainCount
                prefs.feedLastUpdated = stamp
                prefs.lastFeedDelta = delta
            }
            if (adRes.success) {
                adBlockDomainCount = adRes.domainCount
                prefs.adBlockDomainCount = adRes.domainCount
                prefs.adBlockLastUpdated = stamp
            }
            feedStatusMsg = when {
                threatRes.success && adRes.success ->
                    "Đã nạp ${threatRes.domainCount} domain mã độc + ${adRes.domainCount} domain quảng cáo (GZIP)."
                threatRes.success -> threatRes.message
                adRes.success -> adRes.message
                else -> threatRes.message
            }
            dbStats = withContext(Dispatchers.IO) { SignatureDbManager.getStorageStats(this@MainActivity) }
            isUpdatingFeeds = false
        }
    }

    private fun runSecurityAgent(targetFile: FileScanResult?) {
        if (isAgentRunning) return
        isAgentRunning = true
        agentReport = null
        lifecycleScope.launch {
            val report = withContext(Dispatchers.IO) {
                SentinelAiAgent.runFullAssessment(
                    context = this@MainActivity,
                    apiKey = prefs.geminiApiKey,
                    modelName = prefs.geminiModel,
                    thinkingLevel = prefs.geminiThinkingLevel,
                    dohEnabled = dohEnabled,
                    dohStrictMode = dohStrictMode,
                    adBlockEnabled = adBlockEnabled,
                    feedDomainCount = feedDomainCount,
                    targetFile = targetFile,
                    onProgress = { progress ->
                        runOnUiThread { agentSteps = progress }
                    }
                )
            }
            agentReport = report
            agentSteps = report.steps
            isAgentRunning = false
        }
    }

    private fun askAiQuestion(question: String) {
        if (isAskingAi || question.isBlank()) return
        isAskingAi = true
        val historySnapshot = chatHistory
        lifecycleScope.launch {
            val turn = withContext(Dispatchers.IO) {
                SentinelAiAgent.askSecurityQuestion(
                    question = question,
                    history = historySnapshot,
                    apiKey = prefs.geminiApiKey,
                    modelName = prefs.geminiModel,
                    thinkingLevel = prefs.geminiThinkingLevel,
                    posture = postureReport,
                    auditedApps = auditedApps,
                    dohEnabled = dohEnabled,
                    adBlockEnabled = adBlockEnabled,
                    feedCount = feedDomainCount,
                    targetFile = fileScanResult
                )
            }
            chatHistory = (chatHistory + turn).takeLast(8)
            isAskingAi = false
        }
    }

    private fun handleAgentAction(action: AgentAction, onNavigateToScanner: () -> Unit) {
        when (action.type) {
            AgentActionType.AUTO_HARDEN_ALL -> autoHardenAll()
            AgentActionType.ENABLE_VPN -> {
                if (!FirewallState.state.value.isRunning) toggleVpn()
            }
            AgentActionType.ENABLE_DOH -> {
                dohEnabled = true
                prefs.dohEnabled = true
            }
            AgentActionType.ENABLE_ADBLOCK -> {
                adBlockEnabled = true
                prefs.adBlockEnabled = true
                DnsCache.clear()
            }
            AgentActionType.UPDATE_FEEDS -> updateThreatFeeds()
            AgentActionType.BLOCK_APK_DOMAINS -> blockApkDomains(action.targetDomains)
            AgentActionType.DEEP_SCAN_APP -> {
                val pkg = action.targetPackage ?: return
                deepScanInstalledApp(pkg, onNavigateToScanner)
            }
            AgentActionType.OPEN_APP_SETTINGS -> {
                val pkg = action.targetPackage ?: return
                try {
                    startActivity(
                        Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS).apply {
                            data = Uri.fromParts("package", pkg, null)
                        }
                    )
                } catch (_: Exception) {
                    Toast.makeText(this, "Không mở được cài đặt ứng dụng", Toast.LENGTH_SHORT).show()
                }
            }
            AgentActionType.UNINSTALL_APP -> {
                val pkg = action.targetPackage ?: return
                try {
                    startActivity(
                        Intent(Intent.ACTION_DELETE).apply {
                            data = Uri.parse("package:$pkg")
                        }
                    )
                } catch (_: Exception) {
                    Toast.makeText(this, "Không mở được hộp thoại gỡ cài đặt", Toast.LENGTH_SHORT).show()
                }
            }
            AgentActionType.OPEN_APPS_TAB,
            AgentActionType.OPEN_SYSTEM_TAB -> Unit
        }
    }

    private fun updateIocRules() {
        if (isUpdatingIoc) return
        isUpdatingIoc = true
        iocStatusMsg = "Đang tải ioc_rules.json từ GitHub..."
        lifecycleScope.launch {
            val result = withContext(Dispatchers.IO) {
                RemoteIocUpdater.downloadAndInstall(this@MainActivity, prefs.iocRulesUrl)
            }
            iocRuleCount = result.ruleCount
            iocStatusMsg = result.message
            if (result.success) {
                val stamp = SimpleDateFormat("dd/MM HH:mm", Locale.US).format(Date())
                val updatedLabel = "$stamp (v${result.version})"
                iocRulesUpdated = updatedLabel
                prefs.iocRuleCount = result.ruleCount
                prefs.iocRulesUpdated = updatedLabel
                dbStats = withContext(Dispatchers.IO) { SignatureDbManager.getStorageStats(this@MainActivity) }
            }
            isUpdatingIoc = false
        }
    }

    private fun updateBloomDb() {
        if (isUpdatingBloom) return
        isUpdatingBloom = true
        bloomStatusMsg = "Đang tải cơ sở dữ liệu chữ ký SNTL Bloom từ GitHub Releases..."
        lifecycleScope.launch {
            val (_, msg) = withContext(Dispatchers.IO) {
                SignatureDbManager.downloadBloomDb(this@MainActivity)
            }
            bloomStatusMsg = msg
            dbStats = withContext(Dispatchers.IO) { SignatureDbManager.getStorageStats(this@MainActivity) }
            isUpdatingBloom = false
        }
    }

    private fun checkVirusTotal() {
        val current = fileScanResult ?: return
        isCheckingVt = true
        lifecycleScope.launch {
            val summary = withContext(Dispatchers.IO) {
                ApkFileScanner.queryVirusTotalHash(current.sha256, prefs.virusTotalApiKey)
            }
            fileScanResult = current.copy(virusTotalSummary = summary)
            isCheckingVt = false
        }
    }

    companion object {
        const val EXTRA_AUTO_START_VPN = "com.sentineldroid.security.EXTRA_AUTO_START_VPN"
    }
}
