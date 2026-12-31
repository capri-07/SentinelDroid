package com.sentineldroid.security.ui.screens

import android.widget.Toast
import androidx.compose.animation.AnimatedVisibility
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Block
import androidx.compose.material.icons.rounded.Bolt
import androidx.compose.material.icons.rounded.Check
import androidx.compose.material.icons.rounded.CheckCircle
import androidx.compose.material.icons.rounded.Close
import androidx.compose.material.icons.rounded.CloudDownload
import androidx.compose.material.icons.rounded.DeleteSweep
import androidx.compose.material.icons.rounded.ExpandLess
import androidx.compose.material.icons.rounded.ExpandMore
import androidx.compose.material.icons.rounded.Pause
import androidx.compose.material.icons.rounded.PauseCircleOutline
import androidx.compose.material.icons.rounded.PlayArrow
import androidx.compose.material.icons.rounded.PlayCircleOutline
import androidx.compose.material.icons.rounded.PowerSettingsNew
import androidx.compose.material.icons.rounded.Search
import androidx.compose.material.icons.rounded.Speed
import androidx.compose.material.icons.rounded.Tune
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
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
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.sentineldroid.security.data.SentinelPrefs
import com.sentineldroid.security.scanner.AuditedApp
import com.sentineldroid.security.ui.theme.GlassMetricTile
import com.sentineldroid.security.ui.theme.LiquidGlassButton
import com.sentineldroid.security.ui.theme.LiquidGlassCard
import com.sentineldroid.security.ui.theme.LiquidGlassChip
import com.sentineldroid.security.ui.theme.LiquidGlassPill
import com.sentineldroid.security.ui.theme.LiquidGlassSwitchRow
import com.sentineldroid.security.ui.theme.LiquidGlassTonalButton
import com.sentineldroid.security.ui.theme.SentinelColors
import com.sentineldroid.security.ui.theme.SentinelSpacing
import com.sentineldroid.security.ui.theme.glassTextFieldColors
import com.sentineldroid.security.ui.theme.liquidGlassSurface
import com.sentineldroid.security.vpn.BlockCategory
import com.sentineldroid.security.vpn.DnsCache
import com.sentineldroid.security.vpn.DoHResolver
import com.sentineldroid.security.vpn.DohBenchmarkItem
import com.sentineldroid.security.vpn.DohStats
import com.sentineldroid.security.vpn.FirewallState
import com.sentineldroid.security.vpn.FirewallUiState

@OptIn(ExperimentalLayoutApi::class)
@Composable
fun FirewallScreen(
    firewallState: FirewallUiState,
    dohStats: DohStats,
    auditedApps: List<AuditedApp>,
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
    var splitSearch by rememberSaveable { mutableStateOf("") }
    var bypassPackages by remember { mutableStateOf(prefs.getVpnBypassPackages()) }
    var logFilter by rememberSaveable { mutableIntStateOf(0) }
    var logSearch by rememberSaveable { mutableStateOf("") }
    var expandedLogId by remember { mutableStateOf<Long?>(null) }

    val cacheStats by DnsCache.stats.collectAsStateWithLifecycle()

    val filteredLogs = remember(firewallState.logs, logFilter, logSearch) {
        val base = when (logFilter) {
            1 -> firewallState.logs.filter { it.blocked }
            2 -> firewallState.logs.filter { it.blocked && (it.category == BlockCategory.AD || it.category == BlockCategory.TRACKER) }
            3 -> firewallState.logs.filter { !it.blocked }
            4 -> firewallState.logs.filter { it.dnssec }
            else -> firewallState.logs
        }
        val q = logSearch.trim().lowercase()
        if (q.isEmpty()) base else base.filter {
            it.domain.contains(q) || it.reason.lowercase().contains(q) || it.resolvedIps.any { ip -> ip.contains(q) }
        }
    }

    val filteredSplitApps = remember(auditedApps, splitSearch, bypassPackages) {
        val q = splitSearch.trim().lowercase()
        val list = if (q.isEmpty()) auditedApps else auditedApps.filter {
            it.appName.lowercase().contains(q) || it.packageName.lowercase().contains(q)
        }
        list.sortedByDescending { it.packageName in bypassPackages }
    }

    LazyColumn(
        contentPadding = PaddingValues(horizontal = SentinelSpacing.lg, vertical = SentinelSpacing.md),
        verticalArrangement = Arrangement.spacedBy(SentinelSpacing.md)
    ) {
        // Master VPN & Live KPIs Glass Card
        item(key = "fw_master") {
            LiquidGlassCard(
                modifier = Modifier.fillMaxWidth(),
                accentTint = if (firewallState.isRunning) SentinelColors.SignalEmerald else SentinelColors.SignalCyan,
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
                        val netTag = if (firewallState.activeNetworkLabel.isNotBlank()) " • ${firewallState.activeNetworkLabel}" else ""
                        Text(
                            text = if (firewallState.isRunning) "Đang lọc • $activeEndpointLabel$netTag" else "Chưa kích hoạt TUN cục bộ",
                            style = MaterialTheme.typography.labelMedium,
                            color = if (firewallState.isRunning) SentinelColors.SignalEmerald else SentinelColors.TextSecondary,
                            fontFamily = FontFamily.Monospace,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis
                        )
                    }
                    Spacer(Modifier.width(SentinelSpacing.sm))
                    LiquidGlassButton(
                        onClick = onToggleVpn,
                        accent = if (firewallState.isRunning) SentinelColors.SignalRed else SentinelColors.SignalEmerald,
                        contentColor = if (firewallState.isRunning) SentinelColors.BgCanvas else SentinelColors.OnSignalEmerald
                    ) {
                        Icon(
                            Icons.Rounded.PowerSettingsNew,
                            contentDescription = null,
                            tint = if (firewallState.isRunning) SentinelColors.BgCanvas else SentinelColors.OnSignalEmerald,
                            modifier = Modifier.size(16.dp)
                        )
                        Spacer(Modifier.width(5.dp))
                        Text(
                            if (firewallState.isRunning) "Dừng" else "Bật",
                            style = MaterialTheme.typography.bodyMedium,
                            fontWeight = FontWeight.SemiBold,
                            color = if (firewallState.isRunning) SentinelColors.BgCanvas else SentinelColors.OnSignalEmerald
                        )
                    }
                }

                if (firewallState.isRunning) {
                    LiquidGlassTonalButton(
                        onClick = onPauseResumeAds,
                        accent = if (firewallState.isFilteringPaused) SentinelColors.SignalEmerald else SentinelColors.SignalAmber,
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Icon(
                            imageVector = if (firewallState.isFilteringPaused) Icons.Rounded.PlayCircleOutline else Icons.Rounded.PauseCircleOutline,
                            contentDescription = null,
                            tint = if (firewallState.isFilteringPaused) SentinelColors.SignalEmerald else SentinelColors.SignalAmber,
                            modifier = Modifier.size(17.dp)
                        )
                        Spacer(Modifier.width(6.dp))
                        Text(
                            text = if (firewallState.isFilteringPaused) {
                                "Đang tạm nghỉ chặn quảng cáo — Bấm để lọc lại ngay"
                            } else {
                                "Tạm nghỉ chặn quảng cáo 5 phút (vẫn giữ DoH & chống mã độc)"
                            },
                            style = MaterialTheme.typography.labelMedium,
                            color = SentinelColors.TextPrimary
                        )
                    }
                }

                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(6.dp)
                ) {
                    GlassMetricTile("Truy vấn", "${firewallState.totalQueries}", SentinelColors.SignalCyan, Modifier.weight(1f))
                    GlassMetricTile("Đã chặn", "${firewallState.blockedQueries}", SentinelColors.SignalRed, Modifier.weight(1f))
                    GlassMetricTile("DoH TB", if (dohStats.avgLatencyMs > 0L) "${dohStats.avgLatencyMs}ms" else "--", SentinelColors.SignalEmerald, Modifier.weight(1f))
                    GlassMetricTile("Cache", "${cacheStats.hitRatePercent()}%", SentinelColors.SignalAmber, Modifier.weight(1f))
                }
            }
        }

        // DoH / DNS Resolver + Parallel All-Provider Benchmark Glass Card
        item(key = "fw_doh") {
            LiquidGlassCard(
                modifier = Modifier.fillMaxWidth(),
                accentTint = SentinelColors.SignalCyan
            ) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Text("MÁY CHỦ DNS & DOH (RFC 8484)", style = MaterialTheme.typography.labelMedium, fontFamily = FontFamily.Monospace, color = SentinelColors.SignalCyan)
                    LiquidGlassPill(
                        text = when {
                            dohEnabled && dohStrictMode -> "DOH STRICT"
                            dohEnabled -> "TLS KEEP-ALIVE"
                            else -> "UDP 53"
                        },
                        color = if (dohEnabled) SentinelColors.SignalEmerald else SentinelColors.SignalAmber
                    )
                }

                SentinelPrefs.DNS_PRESETS.forEach { (ip, label) ->
                    val isSelected = selectedDns == ip && prefs.customDohUrl.isBlank()
                    val bench = dohBenchmarkRanking.firstOrNull { it.ip == ip }
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .heightIn(min = 46.dp)
                            .clip(RoundedCornerShape(14.dp))
                            .background(if (isSelected) SentinelColors.SignalEmerald.copy(alpha = 0.14f) else Color.Transparent)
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
                        Row(
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(8.dp),
                            modifier = Modifier.weight(1f)
                        ) {
                            Icon(
                                imageVector = Icons.Rounded.Check,
                                contentDescription = if (isSelected) "Đang chọn" else null,
                                tint = if (isSelected) SentinelColors.SignalEmerald else Color.Transparent,
                                modifier = Modifier.size(17.dp)
                            )
                            Text(
                                text = label,
                                style = MaterialTheme.typography.bodyMedium,
                                fontWeight = if (isSelected) FontWeight.SemiBold else FontWeight.Normal,
                                color = if (isSelected) SentinelColors.TextPrimary else SentinelColors.TextSecondary,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis
                            )
                        }
                        Spacer(Modifier.width(6.dp))
                        if (bench != null) {
                            val bText = if (bench.success) "${bench.latencyMs}ms" else "Lỗi"
                            val bColor = when {
                                !bench.success -> SentinelColors.SignalRed
                                bench.latencyMs <= 120L -> SentinelColors.SignalEmerald
                                bench.latencyMs <= 260L -> SentinelColors.SignalAmber
                                else -> SentinelColors.SignalRed
                            }
                            LiquidGlassPill(text = bText, color = bColor)
                        } else {
                            Text(ip, style = MaterialTheme.typography.labelMedium, fontFamily = FontFamily.Monospace, color = SentinelColors.SignalCyan)
                        }
                    }
                }

                // Custom DoH + Single Probe + Benchmark All Providers
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(SentinelSpacing.xs)
                ) {
                    LiquidGlassTonalButton(
                        onClick = { showCustomDohEditor = !showCustomDohEditor },
                        accent = SentinelColors.SignalCyan,
                        modifier = Modifier.weight(1f)
                    ) {
                        Icon(Icons.Rounded.Tune, contentDescription = null, tint = SentinelColors.SignalCyan, modifier = Modifier.size(15.dp))
                        Spacer(Modifier.width(5.dp))
                        Text(if (prefs.customDohUrl.isNotBlank()) "DoH riêng" else "Tùy chỉnh", style = MaterialTheme.typography.labelMedium, color = SentinelColors.TextPrimary)
                    }
                    LiquidGlassTonalButton(
                        onClick = onBenchmarkDoh,
                        enabled = !isTestingDoh,
                        accent = SentinelColors.SignalBlue,
                        modifier = Modifier.weight(1f)
                    ) {
                        if (isTestingDoh) {
                            CircularProgressIndicator(modifier = Modifier.size(14.dp), strokeWidth = 2.dp, color = SentinelColors.SignalCyan)
                        } else {
                            Icon(Icons.Rounded.Speed, contentDescription = null, tint = SentinelColors.SignalBlue, modifier = Modifier.size(15.dp))
                        }
                        Spacer(Modifier.width(5.dp))
                        Text("Đo hiện tại", style = MaterialTheme.typography.labelMedium, color = SentinelColors.TextPrimary)
                    }
                    LiquidGlassTonalButton(
                        onClick = onBenchmarkAllDoh,
                        enabled = !isTestingDoh,
                        accent = SentinelColors.SignalEmerald,
                        modifier = Modifier.weight(1f)
                    ) {
                        Icon(Icons.Rounded.Bolt, contentDescription = null, tint = SentinelColors.SignalEmerald, modifier = Modifier.size(15.dp))
                        Spacer(Modifier.width(4.dp))
                        Text("Đo tất cả", style = MaterialTheme.typography.labelMedium, color = SentinelColors.TextPrimary)
                    }
                }

                // Quick-Pick Fastest DoH Provider after benchmarkAll
                val fastest = dohBenchmarkRanking.firstOrNull { it.success }
                if (fastest != null) {
                    LiquidGlassButton(
                        onClick = {
                            selectedDns = fastest.ip
                            prefs.upstreamDns = fastest.ip
                            customDohInput = ""
                            prefs.customDohUrl = ""
                            DnsCache.clear()
                            DoHResolver.resetBreaker()
                            Toast.makeText(context, "Đã chuyển sang ${fastest.label} (${fastest.latencyMs}ms)", Toast.LENGTH_SHORT).show()
                        },
                        accent = SentinelColors.SignalEmerald,
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Icon(Icons.Rounded.Bolt, contentDescription = null, tint = SentinelColors.OnSignalEmerald, modifier = Modifier.size(16.dp))
                        Spacer(Modifier.width(6.dp))
                        Text(
                            text = "Chọn nhanh nhất: ${fastest.ip} (${fastest.latencyMs}ms)",
                            style = MaterialTheme.typography.labelMedium,
                            fontWeight = FontWeight.Bold,
                            color = SentinelColors.OnSignalEmerald
                        )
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
                            shape = RoundedCornerShape(16.dp),
                            colors = glassTextFieldColors(SentinelColors.SignalCyan),
                            modifier = Modifier.fillMaxWidth()
                        )
                        Row(horizontalArrangement = Arrangement.spacedBy(SentinelSpacing.sm)) {
                            LiquidGlassButton(
                                onClick = {
                                    prefs.customDohUrl = customDohInput.trim()
                                    DnsCache.clear()
                                    DoHResolver.resetBreaker()
                                    Toast.makeText(context, "Đã áp dụng DoH tùy chỉnh", Toast.LENGTH_SHORT).show()
                                },
                                modifier = Modifier.weight(1f)
                            ) {
                                Text("Áp dụng DoH riêng", style = MaterialTheme.typography.labelMedium, color = SentinelColors.OnSignalEmerald, fontWeight = FontWeight.SemiBold)
                            }
                            if (customDohInput.isNotBlank() || prefs.customDohUrl.isNotBlank()) {
                                LiquidGlassTonalButton(
                                    onClick = {
                                        customDohInput = ""
                                        prefs.customDohUrl = ""
                                        DnsCache.clear()
                                    }
                                ) {
                                    Text("Mặc định", style = MaterialTheme.typography.labelMedium, color = SentinelColors.TextPrimary)
                                }
                            }
                        }
                    }
                }

                dohBenchmarkMsg?.let { msg ->
                    Text(msg, style = MaterialTheme.typography.labelMedium, fontFamily = FontFamily.Monospace, color = SentinelColors.SignalEmerald)
                }

                HorizontalDivider(color = SentinelColors.GlassRimSoft)

                LiquidGlassSwitchRow(
                    title = "Mã hóa DNS-over-HTTPS (DoH Keep-Alive)",
                    subtitle = if (dohEnabled) "Failover 3 tầng + gộp truy vấn trùng • ${prefs.activeDohEndpoint()}" else "Đang chạy UDP cổng 53 không mã hóa",
                    checked = dohEnabled,
                    accent = SentinelColors.SignalCyan,
                    onCheckedChange = onToggleDoh
                )
                AnimatedVisibility(visible = dohEnabled) {
                    Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
                        HorizontalDivider(color = SentinelColors.GlassRimSoft)
                        LiquidGlassSwitchRow(
                            title = "Chế độ DoH Strict (Chống hạ cấp UDP 53)",
                            subtitle = "Tuyệt đối không rơi xuống DNS thường nếu nhà mạng bóp HTTPS; ưu tiên Stale Cache",
                            checked = dohStrictMode,
                            accent = SentinelColors.SignalViolet,
                            onCheckedChange = onToggleDohStrict
                        )
                    }
                }
                HorizontalDivider(color = SentinelColors.GlassRimSoft)
                LiquidGlassSwitchRow(
                    title = "Bóc tách CNAME ẩn (Anti-Cloaking)",
                    subtitle = "Chặn tracker/C2 núp bóng tên miền con bằng bản ghi CNAME",
                    checked = cnameUnmasking,
                    accent = SentinelColors.SignalEmerald,
                    onCheckedChange = onToggleCnameUnmasking
                )
                HorizontalDivider(color = SentinelColors.GlassRimSoft)
                LiquidGlassSwitchRow(
                    title = "Chống tấn công DNS Rebinding",
                    subtitle = "Chặn tên miền công cộng trỏ IP router/localhost nội bộ (không báo nhầm 0.0.0.0)",
                    checked = dnsRebindProtection,
                    accent = SentinelColors.SignalEmerald,
                    onCheckedChange = onToggleDnsRebind
                )
                HorizontalDivider(color = SentinelColors.GlassRimSoft)
                LiquidGlassSwitchRow(
                    title = "Chặn truy vấn DNS ANY (QTYPE 255)",
                    subtitle = "Từ chối truy vấn khuếch đại/do thám bất thường với mã REFUSED",
                    checked = blockAnyQueries,
                    accent = SentinelColors.SignalCyan,
                    onCheckedChange = onToggleBlockAny
                )

                val breakerOpen = remember(dohStats) { DoHResolver.isCircuitOpen() }
                if (dohEnabled || dohStats.successCount > 0 || dohStats.fallbackCount > 0) {
                    Text(
                        text = "DoH OK: ${dohStats.successCount} | Gộp: ${dohStats.coalescedCount} | DNSSEC: ${dohStats.dnssecCount} | FB: ${dohStats.fallbackCount}" +
                            (if (dohStats.lastLatencyMs > 0L) " | ${dohStats.lastLatencyMs}ms (TB ${dohStats.avgLatencyMs}ms)" else "") +
                            (if (breakerOpen) " | BREAKER MỞ" else ""),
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
                            text = "Cache: ${cacheStats.hitRatePercent()}% (${cacheStats.hits} hit, ${cacheStats.negativeHits} neg) • ${cacheStats.entries}/${DnsCache.MAX_ENTRIES}",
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

        // Granular AdBlock, Trackers & Threat Feed Sync Glass Card
        item(key = "fw_adblock") {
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
                        Text("CHẶN QUẢNG CÁO, TRACKER & THREAT FEEDS", style = MaterialTheme.typography.labelMedium, fontFamily = FontFamily.Monospace, color = SentinelColors.SignalAmber)
                        Text(
                            text = if (feedDomainCount > 0 || adBlockDomainCount > 0) {
                                "$feedDomainCount mã độc • $adBlockDomainCount quảng cáo"
                            } else {
                                "Đang dùng bộ lọc nội bộ (bấm Cập nhật tải 200k+ domain)"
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
                    LiquidGlassTonalButton(
                        onClick = onUpdateFeeds,
                        enabled = !isUpdatingFeeds,
                        accent = SentinelColors.SignalAmber
                    ) {
                        if (isUpdatingFeeds) {
                            CircularProgressIndicator(modifier = Modifier.size(16.dp), strokeWidth = 2.dp, color = SentinelColors.SignalAmber)
                        } else {
                            Icon(Icons.Rounded.CloudDownload, contentDescription = null, tint = SentinelColors.SignalAmber, modifier = Modifier.size(17.dp))
                        }
                        Spacer(Modifier.width(6.dp))
                        Text(if (isUpdatingFeeds) "Đang tải" else "Cập nhật", style = MaterialTheme.typography.labelMedium, color = SentinelColors.TextPrimary)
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
                    Text(msg, style = MaterialTheme.typography.labelMedium, color = SentinelColors.SignalCyan)
                }

                HorizontalDivider(color = SentinelColors.GlassRimSoft)

                LiquidGlassSwitchRow(
                    title = "Chặn quảng cáo Web, In-App & DoH Canary",
                    subtitle = "OISD Small + AdGuard DNS + Mạng QC VN + Chặn trình duyệt né VPN",
                    checked = adBlockEnabled,
                    accent = SentinelColors.SignalAmber,
                    onCheckedChange = onToggleAdBlock
                )
                HorizontalDivider(color = SentinelColors.GlassRimSoft)
                LiquidGlassSwitchRow(
                    title = "Chặn Telemetry OEM & SDK theo dõi",
                    subtitle = "OPPO/ColorOS, Realme, Xiaomi/MIUI, Samsung, AppsFlyer, Adjust, TikTok Analytics",
                    checked = blockTrackerTelemetry,
                    accent = SentinelColors.SignalAmber,
                    onCheckedChange = onToggleTrackerTelemetry
                )
                HorizontalDivider(color = SentinelColors.GlassRimSoft)
                LiquidGlassSwitchRow(
                    title = "Chặn Pixel Mạng XH & Session Replay",
                    subtitle = "Chặn Hotjar, FullStory, Clarity, Mixpanel, Amplitude, Snapchat/X/Meta Pixel",
                    checked = blockSocialTrackers,
                    accent = SentinelColors.SignalViolet,
                    onCheckedChange = onToggleSocialTrackers
                )
                HorizontalDivider(color = SentinelColors.GlassRimSoft)
                LiquidGlassSwitchRow(
                    title = "Lá chắn Gia đình (Chặn Cờ bạc / 18+)",
                    subtitle = "Chặn tên miền cá độ, tài xỉu, nhà cái và trang người lớn phổ biến",
                    checked = familySafeShield,
                    accent = SentinelColors.SignalRed,
                    onCheckedChange = onToggleFamilySafe
                )
                AnimatedVisibility(visible = adBlockEnabled) {
                    Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
                        HorizontalDivider(color = SentinelColors.GlassRimSoft)
                        LiquidGlassSwitchRow(
                            title = "Chế độ nghiêm ngặt (Strict + HaGeZi Multi Light)",
                            subtitle = "Nạp thêm HaGeZi Light khi đồng bộ feed để chặn sâu tối đa",
                            checked = strictAdBlock,
                            accent = SentinelColors.SignalAmber,
                            onCheckedChange = onToggleStrictAdBlock
                        )
                    }
                }
                HorizontalDivider(color = SentinelColors.GlassRimSoft)
                LiquidGlassSwitchRow(
                    title = "Phản hồi siêu tốc Zero-IP (0.0.0.0 / ::)",
                    subtitle = if (zeroIpBlockResponse) "Đang trả 0.0.0.0/:: đóng khung quảng cáo tức thì" else "Đang trả mã lỗi cổ điển NXDOMAIN",
                    checked = zeroIpBlockResponse,
                    accent = SentinelColors.SignalEmerald,
                    onCheckedChange = onToggleZeroIp
                )
                HorizontalDivider(color = SentinelColors.GlassRimSoft)
                LiquidGlassSwitchRow(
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
                        LiquidGlassChip(
                            label = "Mọi mạng",
                            selected = !autoUpdateWifiOnly,
                            onClick = { onToggleWifiOnly(false) }
                        )
                        LiquidGlassChip(
                            label = "Chỉ Wi-Fi",
                            selected = autoUpdateWifiOnly,
                            onClick = { onToggleWifiOnly(true) }
                        )
                    }
                }
            }
        }

        // Advanced VPN Dual-Stack, Auto-Boot & Searchable Split-Tunneling
        item(key = "fw_vpn_adv") {
            LiquidGlassCard(
                modifier = Modifier.fillMaxWidth(),
                accentTint = SentinelColors.SignalEmerald
            ) {
                Text("CẤU HÌNH VPN NÂNG CAO & SPLIT-TUNNELING", style = MaterialTheme.typography.labelMedium, fontFamily = FontFamily.Monospace, color = SentinelColors.SignalEmerald)

                LiquidGlassSwitchRow(
                    title = "Chống rò rỉ DNS IPv6 (Dual-Stack IPv4/v6)",
                    subtitle = "Bắt và lọc cả gói tin UDP DNS qua IPv6 4G/5G + setMetered(false) không tốn quota Wi-Fi",
                    checked = ipv6VpnEnabled,
                    accent = SentinelColors.SignalEmerald,
                    onCheckedChange = onToggleIpv6Vpn
                )
                HorizontalDivider(color = SentinelColors.GlassRimSoft)
                LiquidGlassSwitchRow(
                    title = "Tự khởi động VPN khi bật máy",
                    subtitle = "Tự động kích hoạt lại tường lửa sau khi khởi động lại Android (hỗ trợ cả Quick Settings Tile)",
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
                    Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                        OutlinedTextField(
                            value = splitSearch,
                            onValueChange = { splitSearch = it },
                            placeholder = { Text("Tìm ứng dụng để bỏ qua VPN...", style = MaterialTheme.typography.bodyMedium) },
                            leadingIcon = { Icon(Icons.Rounded.Search, contentDescription = null, tint = SentinelColors.TextSecondary, modifier = Modifier.size(18.dp)) },
                            singleLine = true,
                            shape = RoundedCornerShape(14.dp),
                            colors = glassTextFieldColors(SentinelColors.SignalEmerald),
                            modifier = Modifier.fillMaxWidth()
                        )
                        if (filteredSplitApps.isEmpty()) {
                            Text("Không tìm thấy ứng dụng phù hợp.", style = MaterialTheme.typography.labelMedium, color = SentinelColors.TextSecondary)
                        } else {
                            FlowRow(
                                horizontalArrangement = Arrangement.spacedBy(6.dp),
                                verticalArrangement = Arrangement.spacedBy(6.dp)
                            ) {
                                filteredSplitApps.take(45).forEach { app ->
                                    val isBypassed = app.packageName in bypassPackages
                                    LiquidGlassChip(
                                        label = app.appName,
                                        selected = isBypassed,
                                        onClick = {
                                            prefs.setVpnBypassPackage(app.packageName, !isBypassed)
                                            bypassPackages = prefs.getVpnBypassPackages()
                                            onReloadVpn()
                                        },
                                        accent = SentinelColors.SignalAmber
                                    )
                                }
                            }
                            Text(
                                text = "Mẹo: Bạn có thể thêm ô 'Liquid Shield' trên thanh Quick Settings Android để bật/tắt 1 chạm.",
                                style = MaterialTheme.typography.labelMedium,
                                color = SentinelColors.TextSecondary
                            )
                        }
                    }
                }
            }
        }

        // Dual Blacklist & Whitelist Rules (Supports bulk paste & kw:keyword)
        item(key = "fw_rules") {
            LiquidGlassCard(
                modifier = Modifier.fillMaxWidth(),
                accentTint = if (ruleMode == 0) SentinelColors.SignalRed else SentinelColors.SignalEmerald
            ) {
                Text("LUẬT TỰ CHẶN & WHITELIST (HỖ TRỢ kw:TỪ_KHÓA)", style = MaterialTheme.typography.labelMedium, fontFamily = FontFamily.Monospace, color = SentinelColors.TextSecondary)
                Row(horizontalArrangement = Arrangement.spacedBy(SentinelSpacing.sm)) {
                    LiquidGlassChip(
                        label = "Tự chặn (${customDomains.size})",
                        selected = ruleMode == 0,
                        onClick = { ruleMode = 0 },
                        accent = SentinelColors.SignalRed
                    )
                    LiquidGlassChip(
                        label = "Whitelist (${allowedDomains.size})",
                        selected = ruleMode == 1,
                        onClick = { ruleMode = 1 },
                        accent = SentinelColors.SignalEmerald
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
                                if (ruleMode == 0) "Domain hoặc kw:từ_khóa (cách bằng dấu phẩy)" else "Tên miền luôn cho phép",
                                style = MaterialTheme.typography.labelMedium
                            )
                        },
                        placeholder = { Text("ads.example.com, kw:casino", style = MaterialTheme.typography.bodyMedium) },
                        singleLine = true,
                        shape = RoundedCornerShape(16.dp),
                        colors = glassTextFieldColors(if (ruleMode == 0) SentinelColors.SignalRed else SentinelColors.SignalEmerald),
                        modifier = Modifier.weight(1f)
                    )
                    LiquidGlassButton(
                        onClick = {
                            if (domainInput.isNotBlank()) {
                                val count = if (ruleMode == 0) {
                                    prefs.bulkAddCustomBlocked(domainInput)
                                } else {
                                    prefs.bulkAddCustomAllowed(domainInput)
                                }
                                customDomains = prefs.getCustomBlockedDomains().sorted()
                                allowedDomains = prefs.getCustomAllowedDomains().sorted()
                                domainInput = ""
                                DnsCache.clear()
                                if (count > 0) {
                                    Toast.makeText(context, "Đã thêm $count luật mới", Toast.LENGTH_SHORT).show()
                                }
                            }
                        },
                        accent = if (ruleMode == 0) SentinelColors.SignalRed else SentinelColors.SignalEmerald,
                        contentColor = if (ruleMode == 0) SentinelColors.BgCanvas else SentinelColors.OnSignalEmerald
                    ) {
                        Text(
                            "Thêm",
                            color = if (ruleMode == 0) SentinelColors.BgCanvas else SentinelColors.OnSignalEmerald,
                            fontWeight = FontWeight.SemiBold
                        )
                    }
                }

                val activeRuleList = if (ruleMode == 0) customDomains else allowedDomains
                val ruleColor = if (ruleMode == 0) SentinelColors.SignalRed else SentinelColors.SignalEmerald
                if (activeRuleList.isNotEmpty()) {
                    FlowRow(
                        horizontalArrangement = Arrangement.spacedBy(6.dp),
                        verticalArrangement = Arrangement.spacedBy(6.dp)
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

        // Live DNS Inspector Header & Search
        item(key = "fw_log_header") {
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
                        text = "NHẬT KÝ DNS (${filteredLogs.size})",
                        style = MaterialTheme.typography.labelMedium,
                        fontFamily = FontFamily.Monospace,
                        color = SentinelColors.SignalCyan
                    )
                    Row {
                        IconButton(
                            onClick = { FirewallState.setPaused(!firewallState.isPaused) },
                            modifier = Modifier.size(40.dp)
                        ) {
                            Icon(
                                imageVector = if (firewallState.isPaused) Icons.Rounded.PlayArrow else Icons.Rounded.Pause,
                                contentDescription = if (firewallState.isPaused) "Tiếp tục ghi log" else "Tạm dừng dòng log",
                                tint = if (firewallState.isPaused) SentinelColors.SignalAmber else SentinelColors.TextSecondary
                            )
                        }
                        IconButton(
                            onClick = { FirewallState.clearLogs() },
                            modifier = Modifier.size(40.dp)
                        ) {
                            Icon(Icons.Rounded.DeleteSweep, contentDescription = "Xóa nhật ký", tint = SentinelColors.TextSecondary)
                        }
                    }
                }

                OutlinedTextField(
                    value = logSearch,
                    onValueChange = { logSearch = it },
                    placeholder = { Text("Tìm tên miền, IP hoặc lý do chặn...", style = MaterialTheme.typography.bodyMedium) },
                    leadingIcon = { Icon(Icons.Rounded.Search, contentDescription = null, tint = SentinelColors.TextSecondary, modifier = Modifier.size(18.dp)) },
                    trailingIcon = if (logSearch.isNotEmpty()) {
                        {
                            IconButton(onClick = { logSearch = "" }) {
                                Icon(Icons.Rounded.Close, contentDescription = "Xóa tìm kiếm", tint = SentinelColors.TextSecondary, modifier = Modifier.size(16.dp))
                            }
                        }
                    } else null,
                    singleLine = true,
                    shape = RoundedCornerShape(16.dp),
                    colors = glassTextFieldColors(SentinelColors.SignalCyan),
                    modifier = Modifier.fillMaxWidth()
                )

                FlowRow(
                    horizontalArrangement = Arrangement.spacedBy(6.dp),
                    verticalArrangement = Arrangement.spacedBy(6.dp)
                ) {
                    LiquidGlassChip("Tất cả", logFilter == 0, { logFilter = 0 }, accent = SentinelColors.SignalCyan)
                    LiquidGlassChip("Đã chặn (${firewallState.blockedQueries})", logFilter == 1, { logFilter = 1 }, accent = SentinelColors.SignalRed)
                    LiquidGlassChip("QC/Trk (${firewallState.blockedAds + firewallState.blockedTrackers})", logFilter == 2, { logFilter = 2 }, accent = SentinelColors.SignalAmber)
                    LiquidGlassChip("Cho phép", logFilter == 3, { logFilter = 3 }, accent = SentinelColors.SignalEmerald)
                    LiquidGlassChip("DNSSEC (${firewallState.dnssecVerified})", logFilter == 4, { logFilter = 4 }, accent = SentinelColors.SignalViolet)
                }
            }
        }

        if (filteredLogs.isEmpty()) {
            item(key = "fw_log_empty") {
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
                val isAdOrTrk = log.blocked && (log.category == BlockCategory.AD || log.category == BlockCategory.TRACKER)
                val domainColor = when {
                    isAdOrTrk -> SentinelColors.SignalAmber
                    log.blocked -> SentinelColors.SignalRed
                    else -> SentinelColors.TextPrimary
                }
                val isCacheLog = !log.blocked && log.reason.contains("[CACHE]")
                val isCoalescedLog = !log.blocked && log.reason.contains("[COALESCED]")
                val isStaleLog = !log.blocked && log.reason.contains("[STALE-CACHE]")
                val isBreakerLog = !log.blocked && log.reason.contains("[UDP (breaker)]")
                val isThrottledLog = !log.blocked && log.reason.contains("[THROTTLED]")
                val isDohLog = !log.blocked && log.reason.contains("[DoH]")
                val badgeColor = when {
                    isAdOrTrk -> SentinelColors.SignalAmber
                    log.blocked -> SentinelColors.SignalRed
                    isBreakerLog || isThrottledLog || isStaleLog -> SentinelColors.SignalAmber
                    isDohLog -> SentinelColors.SignalCyan
                    isCacheLog || isCoalescedLog -> SentinelColors.SignalEmerald
                    else -> SentinelColors.TextSecondary
                }
                val badgeText = when {
                    log.blocked && log.category == BlockCategory.AD -> "QC"
                    log.blocked && log.category == BlockCategory.TRACKER -> "TRK"
                    log.blocked && log.category == BlockCategory.FAMILY -> "FAM"
                    log.blocked -> "CHẶN"
                    isCacheLog -> "CACHE"
                    isCoalescedLog -> "COALESCE"
                    isStaleLog -> "STALE"
                    isBreakerLog -> "BREAKER"
                    isThrottledLog -> "LIMIT"
                    isDohLog -> if (log.dnssec) "DoH+SEC" else "DoH"
                    else -> "UDP"
                }

                val isExpanded = expandedLogId == log.id
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .liquidGlassSurface(
                            shape = RoundedCornerShape(18.dp),
                            accentTint = badgeColor,
                            topAlpha = 0.12f,
                            bottomAlpha = 0.04f,
                            strongRim = isExpanded
                        )
                        .clickable { expandedLogId = if (isExpanded) null else log.id }
                        .padding(horizontal = 12.dp, vertical = 10.dp),
                    verticalArrangement = Arrangement.spacedBy(6.dp)
                ) {
                    Row(verticalAlignment = Alignment.CenterVertically) {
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
                                color = SentinelColors.SignalCyan,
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
                            val latTag = if (log.latencyMs > 0L) " • ${log.latencyMs}ms" else ""
                            Text(
                                text = "${log.reason}$latTag",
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

                    AnimatedVisibility(visible = isExpanded) {
                        Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
                            HorizontalDivider(color = SentinelColors.GlassRimSoft)
                            if (log.resolvedIps.isNotEmpty()) {
                                Text(
                                    text = "IP giải mã: ${log.resolvedIps.joinToString(", ")}",
                                    style = MaterialTheme.typography.labelMedium,
                                    fontFamily = FontFamily.Monospace,
                                    color = SentinelColors.SignalCyan
                                )
                            }
                            if (log.cnames.isNotEmpty()) {
                                Text(
                                    text = "Chuỗi CNAME: ${log.cnames.joinToString(" -> ")}",
                                    style = MaterialTheme.typography.labelMedium,
                                    fontFamily = FontFamily.Monospace,
                                    color = SentinelColors.SignalAmber
                                )
                            }
                            Text(
                                text = "DNSSEC AD: ${if (log.dnssec) "Đã xác thực" else "Không có"} • Trễ: ${log.latencyMs}ms",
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
