package com.sentineldroid.security.ui

import android.content.Intent
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Apps
import androidx.compose.material.icons.rounded.CheckCircle
import androidx.compose.material.icons.rounded.Close
import androidx.compose.material.icons.rounded.Delete
import androidx.compose.material.icons.rounded.Dns
import androidx.compose.material.icons.rounded.FileOpen
import androidx.compose.material.icons.rounded.Policy
import androidx.compose.material.icons.rounded.Refresh
import androidx.compose.material.icons.rounded.Security
import androidx.compose.material.icons.rounded.Share
import androidx.compose.material.icons.rounded.Shield
import androidx.compose.material.icons.rounded.Warning
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.FilterChip
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.sentineldroid.security.data.SentinelPrefs
import com.sentineldroid.security.posture.PostureReport
import com.sentineldroid.security.scanner.AuditedApp
import com.sentineldroid.security.scanner.FileScanResult
import com.sentineldroid.security.scanner.RiskLevel
import com.sentineldroid.security.ui.theme.AccentAmber
import com.sentineldroid.security.ui.theme.AccentBlue
import com.sentineldroid.security.ui.theme.AccentEmerald
import com.sentineldroid.security.ui.theme.AccentRed
import com.sentineldroid.security.ui.theme.BgDark
import com.sentineldroid.security.ui.theme.BorderMuted
import com.sentineldroid.security.ui.theme.SurfaceCard
import com.sentineldroid.security.ui.theme.SurfaceElevated
import com.sentineldroid.security.ui.theme.TextMuted
import com.sentineldroid.security.ui.theme.TextPrimary
import com.sentineldroid.security.vpn.FirewallState
import com.sentineldroid.security.vpn.FirewallUiState
import org.json.JSONArray
import org.json.JSONObject

@Composable
fun MainScreen(
    firewallState: FirewallUiState,
    postureReport: PostureReport,
    auditedApps: List<AuditedApp>,
    isAuditingApps: Boolean,
    fileScanResult: FileScanResult?,
    isScanningFile: Boolean,
    isCheckingVt: Boolean,
    prefs: SentinelPrefs,
    onToggleVpn: () -> Unit,
    onRefreshAll: () -> Unit,
    onPickFile: () -> Unit,
    onCheckVirusTotal: () -> Unit
) {
    var selectedTab by remember { mutableIntStateOf(0) }
    val context = LocalContext.current

    Scaffold(
        containerColor = BgDark,
        bottomBar = {
            NavigationBar(containerColor = SurfaceCard) {
                val tabs = listOf(
                    Triple(0, "Tổng quan", Icons.Rounded.Shield),
                    Triple(1, "Tường lửa", Icons.Rounded.Dns),
                    Triple(2, "Ứng dụng", Icons.Rounded.Apps),
                    Triple(3, "Quét File", Icons.Rounded.FileOpen),
                    Triple(4, "Hệ thống", Icons.Rounded.Policy)
                )
                tabs.forEach { (idx, label, icon) ->
                    NavigationBarItem(
                        selected = selectedTab == idx,
                        onClick = { selectedTab = idx },
                        icon = { Icon(icon, contentDescription = label) },
                        label = { Text(label, maxLines = 1, fontSize = 10.sp) }
                    )
                }
            }
        }
    ) { innerPadding ->
        Box(
            modifier = Modifier
                .fillMaxSize()
                .padding(innerPadding)
        ) {
            when (selectedTab) {
                0 -> DashboardTab(
                    firewallState = firewallState,
                    postureReport = postureReport,
                    auditedApps = auditedApps,
                    onToggleVpn = onToggleVpn,
                    onRefreshAll = onRefreshAll,
                    onExportReport = {
                        val json = buildJsonReport(firewallState, postureReport, auditedApps)
                        val share = Intent(Intent.ACTION_SEND).apply {
                            type = "text/plain"
                            putExtra(Intent.EXTRA_SUBJECT, "SentinelDroid Security Report")
                            putExtra(Intent.EXTRA_TEXT, json)
                        }
                        context.startActivity(Intent.createChooser(share, "Xuất báo cáo bảo mật"))
                    }
                )
                1 -> FirewallTab(
                    firewallState = firewallState,
                    prefs = prefs,
                    onToggleVpn = onToggleVpn
                )
                2 -> AppsTab(
                    apps = auditedApps,
                    isLoading = isAuditingApps,
                    onRefresh = onRefreshAll
                )
                3 -> FileScannerTab(
                    result = fileScanResult,
                    isScanning = isScanningFile,
                    isCheckingVt = isCheckingVt,
                    onPickFile = onPickFile,
                    onCheckVt = onCheckVirusTotal
                )
                4 -> PostureSettingsTab(
                    report = postureReport,
                    prefs = prefs,
                    onRefresh = onRefreshAll
                )
            }
        }
    }
}

@Composable
private fun DashboardTab(
    firewallState: FirewallUiState,
    postureReport: PostureReport,
    auditedApps: List<AuditedApp>,
    onToggleVpn: () -> Unit,
    onRefreshAll: () -> Unit,
    onExportReport: () -> Unit
) {
    val highRiskCount = auditedApps.count { it.riskLevel == RiskLevel.HIGH || it.riskLevel == RiskLevel.CRITICAL }
    val sideloadCount = auditedApps.count { it.isSideloaded }
    val overallScore = ((postureReport.score * 0.6) +
        (if (firewallState.isRunning) 25 else 5) +
        (15 - (highRiskCount * 3).coerceAtMost(15))).toInt().coerceIn(0, 100)
    val scoreColor = when {
        overallScore >= 80 -> AccentEmerald
        overallScore >= 55 -> AccentAmber
        else -> AccentRed
    }

    LazyColumn(
        contentPadding = PaddingValues(16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        item {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Column {
                    Text("SentinelDroid", fontSize = 24.sp, fontWeight = FontWeight.Bold, color = TextPrimary)
                    Text("Phòng thủ hạ tầng Android 10+", fontSize = 12.sp, color = TextMuted)
                }
                Row {
                    IconButton(onClick = onExportReport) {
                        Icon(Icons.Rounded.Share, contentDescription = "Export", tint = AccentBlue)
                    }
                    IconButton(onClick = onRefreshAll) {
                        Icon(Icons.Rounded.Refresh, contentDescription = "Refresh", tint = TextPrimary)
                    }
                }
            }
        }

        item {
            Card(
                colors = CardDefaults.cardColors(containerColor = SurfaceCard),
                border = BorderStroke(1.dp, scoreColor.copy(alpha = 0.45f)),
                shape = RoundedCornerShape(18.dp),
                modifier = Modifier.fillMaxWidth()
            ) {
                Column(
                    modifier = Modifier.padding(20.dp),
                    horizontalAlignment = Alignment.CenterHorizontally
                ) {
                    Box(
                        modifier = Modifier
                            .size(96.dp)
                            .clip(CircleShape)
                            .background(scoreColor.copy(alpha = 0.14f)),
                        contentAlignment = Alignment.Center
                    ) {
                        Text(
                            "$overallScore",
                            fontSize = 36.sp,
                            fontWeight = FontWeight.ExtraBold,
                            color = scoreColor
                        )
                    }
                    Spacer(Modifier.height(10.dp))
                    Text(
                        text = if (firewallState.isRunning) "Tường lửa DNS ĐANG BẬT" else "Tường lửa DNS đang tắt",
                        color = if (firewallState.isRunning) AccentEmerald else AccentAmber,
                        fontWeight = FontWeight.SemiBold,
                        fontSize = 15.sp
                    )
                    Spacer(Modifier.height(12.dp))
                    Button(
                        onClick = onToggleVpn,
                        colors = ButtonDefaults.buttonColors(
                            containerColor = if (firewallState.isRunning) AccentRed else AccentEmerald
                        ),
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Icon(Icons.Rounded.Security, contentDescription = null)
                        Spacer(Modifier.width(8.dp))
                        Text(
                            if (firewallState.isRunning) "Tắt tường lửa DNS" else "Bật tường lửa DNS cục bộ",
                            fontWeight = FontWeight.Bold
                        )
                    }
                }
            }
        }

        item {
            Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                StatCard("DNS đã chặn", "${firewallState.blockedQueries}", AccentEmerald, Modifier.weight(1f))
                StatCard("DNS đã lọc", "${firewallState.totalQueries}", AccentBlue, Modifier.weight(1f))
            }
        }

        item {
            Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                StatCard("App rủi ro cao", "$highRiskCount", if (highRiskCount > 0) AccentRed else AccentEmerald, Modifier.weight(1f))
                StatCard("App sideload", "$sideloadCount", if (sideloadCount > 0) AccentAmber else AccentEmerald, Modifier.weight(1f))
            }
        }

        item {
            Card(
                colors = CardDefaults.cardColors(containerColor = SurfaceCard),
                border = BorderStroke(1.dp, BorderMuted),
                modifier = Modifier.fillMaxWidth()
            ) {
                Column(Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                    Text("Tình trạng máy", fontWeight = FontWeight.SemiBold, color = TextPrimary)
                    postureReport.checks.filter { !it.passed }.let { issues ->
                        if (issues.isEmpty()) {
                            Text("Không phát hiện cảnh báo an ninh nghiêm trọng.", color = AccentEmerald, fontSize = 13.sp)
                        } else {
                            issues.forEach { item ->
                                Text("• ${item.title}: ${item.status}", color = AccentAmber, fontSize = 13.sp)
                            }
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun FirewallTab(
    firewallState: FirewallUiState,
    prefs: SentinelPrefs,
    onToggleVpn: () -> Unit
) {
    var domainInput by remember { mutableStateOf("") }
    var customDomains by remember { mutableStateOf(prefs.getCustomBlockedDomains().sorted()) }
    var selectedDns by remember { mutableStateOf(prefs.upstreamDns) }

    LazyColumn(
        contentPadding = PaddingValues(16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        item {
            Row(
                Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Column {
                    Text("Tường lửa DNS cục bộ", fontSize = 20.sp, fontWeight = FontWeight.Bold, color = TextPrimary)
                    Text("Upstream: $selectedDns", fontSize = 12.sp, color = TextMuted)
                }
                Button(
                    onClick = onToggleVpn,
                    colors = ButtonDefaults.buttonColors(
                        containerColor = if (firewallState.isRunning) AccentRed else AccentEmerald
                    )
                ) {
                    Text(if (firewallState.isRunning) "Dừng" else "Bật")
                }
            }
        }

        item {
            Card(colors = CardDefaults.cardColors(containerColor = SurfaceCard), border = BorderStroke(1.dp, BorderMuted)) {
                Column(Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text("Chọn DNS bảo mật", fontWeight = FontWeight.SemiBold, color = TextPrimary, fontSize = 13.sp)
                    SentinelPrefs.DNS_PRESETS.forEach { (ip, label) ->
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .clip(RoundedCornerShape(8.dp))
                                .background(if (selectedDns == ip) SurfaceElevated else Color.Transparent)
                                .clickable {
                                    selectedDns = ip
                                    prefs.upstreamDns = ip
                                }
                                .padding(horizontal = 10.dp, vertical = 6.dp),
                            horizontalArrangement = Arrangement.SpaceBetween
                        ) {
                            Text(label, color = TextPrimary, fontSize = 13.sp)
                            Text(ip, color = AccentBlue, fontSize = 12.sp, fontFamily = FontFamily.Monospace)
                        }
                    }
                }
            }
        }

        item {
            Card(colors = CardDefaults.cardColors(containerColor = SurfaceCard), border = BorderStroke(1.dp, BorderMuted)) {
                Column(Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text("Thêm tên miền tự chặn", fontWeight = FontWeight.SemiBold, color = TextPrimary, fontSize = 13.sp)
                    Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        OutlinedTextField(
                            value = domainInput,
                            onValueChange = { domainInput = it },
                            placeholder = { Text("vd: evil-tracker.com", fontSize = 12.sp) },
                            singleLine = true,
                            modifier = Modifier.weight(1f)
                        )
                        Button(onClick = {
                            if (domainInput.isNotBlank()) {
                                prefs.addCustomBlockedDomain(domainInput)
                                customDomains = prefs.getCustomBlockedDomains().sorted()
                                domainInput = ""
                            }
                        }) {
                            Text("Chặn")
                        }
                    }
                    customDomains.forEach { d ->
                        Row(
                            Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            Text(d, color = AccentRed, fontSize = 12.sp, fontFamily = FontFamily.Monospace)
                            IconButton(
                                onClick = {
                                    prefs.removeCustomBlockedDomain(d)
                                    customDomains = prefs.getCustomBlockedDomains().sorted()
                                },
                                modifier = Modifier.size(28.dp)
                            ) {
                                Icon(Icons.Rounded.Close, contentDescription = "Remove", tint = TextMuted, modifier = Modifier.size(16.dp))
                            }
                        }
                    }
                }
            }
        }

        item {
            Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                Text("Nhật ký truy vấn DNS (${firewallState.logs.size})", fontWeight = FontWeight.SemiBold, color = TextPrimary)
                IconButton(onClick = { FirewallState.clearLogs() }) {
                    Icon(Icons.Rounded.Delete, contentDescription = "Clear", tint = TextMuted)
                }
            }
        }

        items(firewallState.logs, key = { it.id }) { log ->
            Surface(
                color = SurfaceCard,
                shape = RoundedCornerShape(10.dp),
                border = BorderStroke(1.dp, if (log.blocked) AccentRed.copy(alpha = 0.4f) else BorderMuted),
                modifier = Modifier.fillMaxWidth()
            ) {
                Row(
                    Modifier.padding(horizontal = 12.dp, vertical = 8.dp),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Column(Modifier.weight(1f)) {
                        Text(
                            log.domain,
                            color = if (log.blocked) AccentRed else TextPrimary,
                            fontSize = 12.sp,
                            fontFamily = FontFamily.Monospace,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis
                        )
                        Text("${log.timestamp} • ${log.reason}", color = TextMuted, fontSize = 11.sp)
                    }
                    Text(
                        if (log.blocked) "CHẶN" else "OK",
                        color = if (log.blocked) AccentRed else AccentEmerald,
                        fontSize = 11.sp,
                        fontWeight = FontWeight.Bold
                    )
                }
            }
        }
    }
}

@Composable
private fun AppsTab(
    apps: List<AuditedApp>,
    isLoading: Boolean,
    onRefresh: () -> Unit
) {
    var filterMode by remember { mutableIntStateOf(0) } // 0=All, 1=High/Critical, 2=Sideloaded
    var expandedPkg by remember { mutableStateOf<String?>(null) }

    val filtered = when (filterMode) {
        1 -> apps.filter { it.riskLevel == RiskLevel.HIGH || it.riskLevel == RiskLevel.CRITICAL }
        2 -> apps.filter { it.isSideloaded }
        else -> apps
    }

    LazyColumn(
        contentPadding = PaddingValues(16.dp),
        verticalArrangement = Arrangement.spacedBy(10.dp)
    ) {
        item {
            Row(
                Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Text("Kiểm tra ứng dụng (${filtered.size})", fontSize = 20.sp, fontWeight = FontWeight.Bold, color = TextPrimary)
                IconButton(onClick = onRefresh) {
                    Icon(Icons.Rounded.Refresh, contentDescription = "Scan", tint = AccentEmerald)
                }
            }
            Spacer(Modifier.height(6.dp))
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                FilterChip(selected = filterMode == 0, onClick = { filterMode = 0 }, label = { Text("Tất cả") })
                FilterChip(selected = filterMode == 1, onClick = { filterMode = 1 }, label = { Text("Rủi ro cao") })
                FilterChip(selected = filterMode == 2, onClick = { filterMode = 2 }, label = { Text("Sideload") })
            }
        }

        if (isLoading) {
            item {
                Box(Modifier.fillMaxWidth().padding(32.dp), contentAlignment = Alignment.Center) {
                    CircularProgressIndicator(color = AccentEmerald)
                }
            }
        } else {
            items(filtered, key = { it.packageName }) { app ->
                val color = riskColor(app.riskLevel)
                val expanded = expandedPkg == app.packageName
                Card(
                    colors = CardDefaults.cardColors(containerColor = SurfaceCard),
                    border = BorderStroke(1.dp, color.copy(alpha = 0.35f)),
                    modifier = Modifier
                        .fillMaxWidth()
                        .clickable { expandedPkg = if (expanded) null else app.packageName }
                ) {
                    Column(Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                        Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
                            Column(Modifier.weight(1f)) {
                                Text(app.appName, color = TextPrimary, fontWeight = FontWeight.SemiBold, maxLines = 1, overflow = TextOverflow.Ellipsis)
                                Text(app.packageName, color = TextMuted, fontSize = 11.sp, fontFamily = FontFamily.Monospace)
                            }
                            Text("${app.riskScore}/100", color = color, fontWeight = FontWeight.Bold, fontSize = 13.sp)
                        }
                        Text(
                            "${app.riskLevel.label} • Nguồn: ${app.installer}",
                            color = color,
                            fontSize = 12.sp
                        )
                        if (expanded) {
                            Spacer(Modifier.height(4.dp))
                            if (app.reasons.isNotEmpty()) {
                                app.reasons.forEach { Text("• $it", color = AccentAmber, fontSize = 11.sp) }
                            }
                            if (app.riskyPermissions.isNotEmpty()) {
                                Text("Quyền nhạy cảm: ${app.riskyPermissions.joinToString(", ")}", color = TextPrimary, fontSize = 11.sp)
                            }
                            Text("APK SHA-256: ${app.apkSha256.take(28)}...", color = TextMuted, fontSize = 10.sp, fontFamily = FontFamily.Monospace)
                            Text("Cert SHA-256: ${app.certSha256.take(28)}...", color = TextMuted, fontSize = 10.sp, fontFamily = FontFamily.Monospace)
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun FileScannerTab(
    result: FileScanResult?,
    isScanning: Boolean,
    isCheckingVt: Boolean,
    onPickFile: () -> Unit,
    onCheckVt: () -> Unit
) {
    LazyColumn(
        contentPadding = PaddingValues(16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        item {
            Text("Quét APK / File trước khi cài", fontSize = 20.sp, fontWeight = FontWeight.Bold, color = TextPrimary)
            Text("Tính SHA-256, độ hỗn loạn Entropy, soi IOC & payload ẩn trong APK.", fontSize = 12.sp, color = TextMuted)
            Spacer(Modifier.height(10.dp))
            Button(
                onClick = onPickFile,
                enabled = !isScanning,
                modifier = Modifier.fillMaxWidth()
            ) {
                Icon(Icons.Rounded.FileOpen, contentDescription = null)
                Spacer(Modifier.width(8.dp))
                Text(if (isScanning) "Đang phân tích..." else "Chọn file / APK để quét")
            }
        }

        if (isScanning) {
            item {
                Box(Modifier.fillMaxWidth().padding(24.dp), contentAlignment = Alignment.Center) {
                    CircularProgressIndicator(color = AccentEmerald)
                }
            }
        } else if (result != null) {
            val color = riskColor(result.riskLevel)
            item {
                Card(
                    colors = CardDefaults.cardColors(containerColor = SurfaceCard),
                    border = BorderStroke(1.dp, color.copy(alpha = 0.5f))
                ) {
                    Column(Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                        Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
                            Text(result.fileName, color = TextPrimary, fontWeight = FontWeight.Bold, modifier = Modifier.weight(1f))
                            Text("${result.riskScore}/100", color = color, fontWeight = FontWeight.ExtraBold)
                        }
                        Text("Mức rủi ro: ${result.riskLevel.label}", color = color, fontSize = 13.sp, fontWeight = FontWeight.SemiBold)
                        Text("Kích thước: ${result.fileSizeBytes / 1024} KB • Entropy: ${"%.2f".format(result.entropy)} / 8.0", color = TextMuted, fontSize = 12.sp)
                        if (result.packageName != null) {
                            Text("Package: ${result.packageName} (${result.versionName})", color = AccentBlue, fontSize = 12.sp, fontFamily = FontFamily.Monospace)
                        }
                        Text("SHA-256: ${result.sha256}", color = TextMuted, fontSize = 10.sp, fontFamily = FontFamily.Monospace)
                        Text("MD5: ${result.md5}", color = TextMuted, fontSize = 10.sp, fontFamily = FontFamily.Monospace)

                        Spacer(Modifier.height(6.dp))
                        OutlinedButton(
                            onClick = onCheckVt,
                            enabled = !isCheckingVt,
                            modifier = Modifier.fillMaxWidth()
                        ) {
                            Text(if (isCheckingVt) "Đang hỏi VirusTotal..." else "Tra hash trên VirusTotal API")
                        }
                        result.virusTotalSummary?.let {
                            Text(it, color = AccentBlue, fontSize = 12.sp, fontWeight = FontWeight.Medium)
                        }
                    }
                }
            }

            if (result.suspiciousEntries.isNotEmpty() || result.iocFindings.isNotEmpty()) {
                item {
                    Card(colors = CardDefaults.cardColors(containerColor = SurfaceCard), border = BorderStroke(1.dp, AccentAmber.copy(alpha = 0.4f))) {
                        Column(Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(5.dp)) {
                            Text("Dấu hiệu bất thường phát hiện", fontWeight = FontWeight.SemiBold, color = AccentAmber)
                            result.suspiciousEntries.forEach { Text("• $it", color = AccentRed, fontSize = 12.sp) }
                            result.iocFindings.forEach { Text("• $it", color = TextPrimary, fontSize = 12.sp) }
                        }
                    }
                }
            }

            if (result.declaredPermissions.isNotEmpty()) {
                item {
                    Card(colors = CardDefaults.cardColors(containerColor = SurfaceCard), border = BorderStroke(1.dp, BorderMuted)) {
                        Column(Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                            Text("Quyền khai báo (${result.declaredPermissions.size})", fontWeight = FontWeight.SemiBold, color = TextPrimary)
                            result.declaredPermissions.take(25).forEach { p ->
                                Text("• ${p.removePrefix("android.permission.")}", color = TextMuted, fontSize = 11.sp, fontFamily = FontFamily.Monospace)
                            }
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun PostureSettingsTab(
    report: PostureReport,
    prefs: SentinelPrefs,
    onRefresh: () -> Unit
) {
    var apiKey by remember { mutableStateOf(prefs.virusTotalApiKey) }
    var savedMsg by remember { mutableStateOf(false) }

    LazyColumn(
        contentPadding = PaddingValues(16.dp),
        verticalArrangement = Arrangement.spacedBy(10.dp)
    ) {
        item {
            Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                Text("An ninh thiết bị (${report.score}/100)", fontSize = 20.sp, fontWeight = FontWeight.Bold, color = TextPrimary)
                IconButton(onClick = onRefresh) {
                    Icon(Icons.Rounded.Refresh, contentDescription = "Recheck", tint = AccentEmerald)
                }
            }
        }

        items(report.checks) { item ->
            val icon = if (item.passed) Icons.Rounded.CheckCircle else Icons.Rounded.Warning
            val color = if (item.passed) AccentEmerald else AccentAmber
            Card(
                colors = CardDefaults.cardColors(containerColor = SurfaceCard),
                border = BorderStroke(1.dp, color.copy(alpha = 0.35f)),
                modifier = Modifier.fillMaxWidth()
            ) {
                Row(Modifier.padding(12.dp), verticalAlignment = Alignment.Top) {
                    Icon(icon, contentDescription = null, tint = color, modifier = Modifier.size(20.dp))
                    Spacer(Modifier.width(10.dp))
                    Column {
                        Text("${item.title} — ${item.status}", color = TextPrimary, fontWeight = FontWeight.SemiBold, fontSize = 13.sp)
                        Text(item.detail, color = TextMuted, fontSize = 12.sp)
                    }
                }
            }
        }

        item {
            Spacer(Modifier.height(6.dp))
            Card(colors = CardDefaults.cardColors(containerColor = SurfaceCard), border = BorderStroke(1.dp, BorderMuted)) {
                Column(Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text("VirusTotal API Key (tùy chọn)", fontWeight = FontWeight.SemiBold, color = TextPrimary)
                    OutlinedTextField(
                        value = apiKey,
                        onValueChange = { apiKey = it; savedMsg = false },
                        placeholder = { Text("Dán API Key miễn phí từ virustotal.com", fontSize = 12.sp) },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth()
                    )
                    Button(onClick = {
                        prefs.virusTotalApiKey = apiKey
                        savedMsg = true
                    }) {
                        Text("Lưu API Key")
                    }
                    if (savedMsg) Text("Đã lưu API Key cục bộ trên máy.", color = AccentEmerald, fontSize = 12.sp)
                }
            }
        }
    }
}

@Composable
private fun StatCard(label: String, value: String, color: Color, modifier: Modifier = Modifier) {
    Card(
        colors = CardDefaults.cardColors(containerColor = SurfaceCard),
        border = BorderStroke(1.dp, BorderMuted),
        modifier = modifier
    ) {
        Column(Modifier.padding(14.dp)) {
            Text(value, fontSize = 24.sp, fontWeight = FontWeight.Bold, color = color)
            Text(label, fontSize = 12.sp, color = TextMuted)
        }
    }
}

private fun riskColor(level: RiskLevel): Color = when (level) {
    RiskLevel.LOW -> AccentEmerald
    RiskLevel.MEDIUM -> AccentBlue
    RiskLevel.HIGH -> AccentAmber
    RiskLevel.CRITICAL -> AccentRed
}

private fun buildJsonReport(
    fw: FirewallUiState,
    posture: PostureReport,
    apps: List<AuditedApp>
): String {
    val root = JSONObject()
    root.put("posture_score", posture.score)
    root.put("vpn_running", fw.isRunning)
    root.put("dns_queries_total", fw.totalQueries)
    root.put("dns_queries_blocked", fw.blockedQueries)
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
