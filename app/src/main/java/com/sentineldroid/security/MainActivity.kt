package com.sentineldroid.security

import android.Manifest
import android.content.Intent
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.core.content.ContextCompat
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.lifecycle.lifecycleScope
import com.sentineldroid.security.data.SentinelPrefs
import com.sentineldroid.security.posture.DevicePostureChecker
import com.sentineldroid.security.posture.PostureReport
import com.sentineldroid.security.scanner.ApkFileScanner
import com.sentineldroid.security.scanner.AppAuditor
import com.sentineldroid.security.scanner.AuditedApp
import com.sentineldroid.security.scanner.FileScanResult
import com.sentineldroid.security.ui.MainScreen
import com.sentineldroid.security.ui.theme.SentinelTheme
import com.sentineldroid.security.vpn.FirewallState
import com.sentineldroid.security.vpn.SentinelVpnService
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

class MainActivity : ComponentActivity() {
    private lateinit var prefs: SentinelPrefs

    private var postureReport by mutableStateOf(PostureReport(100, emptyList(), 0))
    private var auditedApps by mutableStateOf<List<AuditedApp>>(emptyList())
    private var isAuditingApps by mutableStateOf(false)
    private var fileScanResult by mutableStateOf<FileScanResult?>(null)
    private var isScanningFile by mutableStateOf(false)
    private var isCheckingVt by mutableStateOf(false)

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
        prefs = SentinelPrefs(this)

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            notificationPermissionLauncher.launch(Manifest.permission.POST_NOTIFICATIONS)
        }

        refreshAll()

        setContent {
            SentinelTheme {
                val fwState by FirewallState.state.collectAsStateWithLifecycle()
                MainScreen(
                    firewallState = fwState,
                    postureReport = postureReport,
                    auditedApps = auditedApps,
                    isAuditingApps = isAuditingApps,
                    fileScanResult = fileScanResult,
                    isScanningFile = isScanningFile,
                    isCheckingVt = isCheckingVt,
                    prefs = prefs,
                    onToggleVpn = { toggleVpn() },
                    onRefreshAll = { refreshAll() },
                    onPickFile = { filePickerLauncher.launch(arrayOf("*/*")) },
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

    private fun refreshAll() {
        isAuditingApps = true
        lifecycleScope.launch {
            val posture = withContext(Dispatchers.IO) {
                DevicePostureChecker.runChecks(this@MainActivity)
            }
            postureReport = posture

            val apps = withContext(Dispatchers.IO) {
                AppAuditor.auditInstalledApps(this@MainActivity, includeSystem = false)
            }
            auditedApps = apps
            isAuditingApps = false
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
