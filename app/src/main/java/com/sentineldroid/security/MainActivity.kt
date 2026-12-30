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
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.core.content.ContextCompat
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.lifecycle.lifecycleScope
import com.sentineldroid.security.ai.AgentAction
import com.sentineldroid.security.ai.AgentActionType
import com.sentineldroid.security.ai.AgentReport
import com.sentineldroid.security.ai.AgentStep
import com.sentineldroid.security.ai.SentinelAiAgent
import com.sentineldroid.security.data.SentinelPrefs
import com.sentineldroid.security.posture.DevicePostureChecker
import com.sentineldroid.security.posture.PostureReport
import com.sentineldroid.security.scanner.ApkFileScanner
import com.sentineldroid.security.scanner.AppAuditor
import com.sentineldroid.security.scanner.AuditedApp
import com.sentineldroid.security.scanner.FileScanResult
import com.sentineldroid.security.scanner.RemoteIocUpdater
import com.sentineldroid.security.scanner.SignatureDbManager
import com.sentineldroid.security.scanner.SignatureDbStats
import com.sentineldroid.security.ui.MainScreen
import com.sentineldroid.security.ui.theme.SentinelTheme
import com.sentineldroid.security.vpn.BlocklistUpdater
import com.sentineldroid.security.vpn.DnsCache
import com.sentineldroid.security.vpn.DoHResolver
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
    private var isAuditingApps by mutableStateOf(false)
    private var fileScanResult by mutableStateOf<FileScanResult?>(null)
    private var isScanningFile by mutableStateOf(false)
    private var isCheckingVt by mutableStateOf(false)

    private var feedDomainCount by mutableIntStateOf(0)
    private var feedLastUpdated by mutableStateOf("Chưa cập nhật")
    private var lastFeedDelta by mutableIntStateOf(0)
    private var isUpdatingFeeds by mutableStateOf(false)
    private var feedStatusMsg by mutableStateOf<String?>(null)

    private var dohEnabled by mutableStateOf(true)
    private var dnsRebindProtection by mutableStateOf(true)
    private var cnameUnmasking by mutableStateOf(true)
    private var adBlockEnabled by mutableStateOf(true)
    private var strictAdBlock by mutableStateOf(false)
    private var zeroIpBlockResponse by mutableStateOf(true)
    private var ipv6VpnEnabled by mutableStateOf(true)
    private var autoStartOnBoot by mutableStateOf(false)
    private var auditSystemApps by mutableStateOf(false)
    private var adBlockDomainCount by mutableIntStateOf(0)
    private var autoUpdateFeeds by mutableStateOf(true)
    private var autoUpdateWifiOnly by mutableStateOf(false)
    private var isAutoUpdateScheduled by mutableStateOf(false)

    private var isTestingDoh by mutableStateOf(false)
    private var dohBenchmarkMsg by mutableStateOf<String?>(null)

    private var agentReport by mutableStateOf<AgentReport?>(null)
    private var agentSteps by mutableStateOf<List<AgentStep>>(emptyList())
    private var isAgentRunning by mutableStateOf(false)
    private var aiQaAnswer by mutableStateOf<Pair<String, String>?>(null)
    private var isAskingAi by mutableStateOf(false)

    private var iocRuleCount by mutableIntStateOf(55)
    private var iocRulesUpdated by mutableStateOf("Mặc định (55 luật)")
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
        feedDomainCount = prefs.feedDomainCount
        feedLastUpdated = prefs.feedLastUpdated
        lastFeedDelta = prefs.lastFeedDelta
        dohEnabled = prefs.dohEnabled
        dnsRebindProtection = prefs.dnsRebindProtection
        cnameUnmasking = prefs.cnameUnmasking
        adBlockEnabled = prefs.adBlockEnabled
        strictAdBlock = prefs.strictAdBlock
        zeroIpBlockResponse = prefs.zeroIpBlockResponse
        ipv6VpnEnabled = prefs.ipv6VpnEnabled
        autoStartOnBoot = prefs.autoStartOnBoot
        auditSystemApps = prefs.auditSystemApps
        adBlockDomainCount = prefs.adBlockDomainCount
        autoUpdateFeeds = prefs.autoUpdateFeeds
        autoUpdateWifiOnly = prefs.autoUpdateWifiOnly
        iocRuleCount = prefs.iocRuleCount
        iocRulesUpdated = prefs.iocRulesUpdated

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
                    fileScanResult = fileScanResult,
                    isScanningFile = isScanningFile,
                    isCheckingVt = isCheckingVt,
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
                    onBenchmarkDoh = { benchmarkDoh() },
                    prefs = prefs,
                    onToggleVpn = { toggleVpn() },
                    onReloadVpn = { reloadVpnIfRunning() },
                    onToggleDoh = { enabled ->
                        dohEnabled = enabled
                        prefs.dohEnabled = enabled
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
                    aiQaAnswer = aiQaAnswer,
                    isAskingAi = isAskingAi,
                    onAskAiQuestion = { q -> askAiQuestion(q) },
                    onRunAiAgent = { targetFile -> runSecurityAgent(targetFile) },
                    onExecuteAgentAction = { action, navigateToScanner ->
                        handleAgentAction(action, navigateToScanner)
                    },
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
                Toast.makeText(this@MainActivity, "Không đọc được file APK của $packageName", Toast.LENGTH_SHORT).show()
            }
            isScanningFile = false
        }
    }

    private fun updateThreatFeeds() {
        if (isUpdatingFeeds) return
        isUpdatingFeeds = true
        val adFeeds = if (strictAdBlock) {
            BlocklistUpdater.ADBLOCK_FEEDS
        } else {
            BlocklistUpdater.ADBLOCK_FEEDS.take(2)
        }
        feedStatusMsg = "Đang đồng bộ Threat Feed & AdBlock (${adFeeds.size} nguồn)..."
        lifecycleScope.launch {
            val previousCount = prefs.feedDomainCount
            val (result, adResult) = withContext(Dispatchers.IO) {
                coroutineScope {
                    val tJob = async { BlocklistUpdater.downloadAndInstall(this@MainActivity) }
                    val aJob = async { BlocklistUpdater.downloadAndInstallAdBlock(this@MainActivity, adFeeds) }
                    Pair(tJob.await(), aJob.await())
                }
            }
            val stamp = SimpleDateFormat("dd/MM HH:mm", Locale.US).format(Date())
            feedDomainCount = result.domainCount
            if (adResult.success) {
                adBlockDomainCount = adResult.domainCount
                prefs.adBlockDomainCount = adResult.domainCount
                prefs.adBlockLastUpdated = stamp
            }
            if (result.success) {
                val delta = result.domainCount - previousCount
                feedLastUpdated = stamp
                lastFeedDelta = delta
                prefs.feedLastUpdated = stamp
                prefs.feedDomainCount = result.domainCount
                prefs.lastFeedDelta = delta
                dbStats = withContext(Dispatchers.IO) { SignatureDbManager.getStorageStats(this@MainActivity) }
            }
            feedStatusMsg = when {
                result.success && adResult.success ->
                    "Đã nạp ${result.domainCount} domain mã độc + ${adResult.domainCount} domain quảng cáo."
                result.success -> "${result.message} • AdBlock: ${adResult.message}"
                adResult.success -> "AdBlock OK (${adResult.domainCount} domain) • Threat: ${result.message}"
                else -> "${result.message} | ${adResult.message}"
            }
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
        lifecycleScope.launch {
            val answer = withContext(Dispatchers.IO) {
                SentinelAiAgent.askSecurityQuestion(
                    question = question,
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
            aiQaAnswer = answer
            isAskingAi = false
        }
    }

    private fun handleAgentAction(action: AgentAction, onNavigateToScanner: () -> Unit) {
        when (action.type) {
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
}
