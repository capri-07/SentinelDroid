package com.sentineldroid.security.ui.screens

import android.widget.Toast
import androidx.compose.animation.AnimatedVisibility
import androidx.compose.animation.animateColorAsState
import androidx.compose.animation.core.Animatable
import androidx.compose.animation.core.tween
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.animation.slideInVertically
import androidx.compose.animation.slideOutVertically
import androidx.compose.foundation.ExperimentalFoundationApi
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.interaction.MutableInteractionSource
import androidx.compose.foundation.interaction.collectIsPressedAsState
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.LazyRow
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.ArrowUpward
import androidx.compose.material.icons.rounded.Block
import androidx.compose.material.icons.rounded.Bolt
import androidx.compose.material.icons.rounded.Check
import androidx.compose.material.icons.rounded.CheckCircle
import androidx.compose.material.icons.rounded.Close
import androidx.compose.material.icons.rounded.CloudDownload
import androidx.compose.material.icons.rounded.DeleteSweep
import androidx.compose.material.icons.rounded.Pause
import androidx.compose.material.icons.rounded.PauseCircleOutline
import androidx.compose.material.icons.rounded.PlayArrow
import androidx.compose.material.icons.rounded.PlayCircleOutline
import androidx.compose.material.icons.rounded.PowerSettingsNew
import androidx.compose.material.icons.rounded.Search
import androidx.compose.material.icons.rounded.Speed
import androidx.compose.material.icons.rounded.Tune
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.derivedStateOf
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableLongStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.platform.LocalView
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.sentineldroid.security.data.SentinelPrefs
import com.sentineldroid.security.scanner.AuditedApp
import com.sentineldroid.security.ui.theme.GlassMetricCounterTile
import com.sentineldroid.security.ui.theme.GlassMetricTile
import com.sentineldroid.security.ui.theme.LiquidGlassAccordion
import com.sentineldroid.security.ui.theme.LiquidGlassButton
import com.sentineldroid.security.ui.theme.LiquidGlassCard
import com.sentineldroid.security.ui.theme.LiquidGlassChip
import com.sentineldroid.security.ui.theme.LiquidGlassPill
import com.sentineldroid.security.ui.theme.LiquidGlassSegmentedBar
import com.sentineldroid.security.ui.theme.LiquidGlassSwitchRow
import com.sentineldroid.security.ui.theme.LiquidGlassTonalButton
import com.sentineldroid.security.ui.theme.LocalSentinelMotionEnv
import com.sentineldroid.security.ui.theme.PulseStatusDot
import com.sentineldroid.security.ui.theme.SentinelColors
import com.sentineldroid.security.ui.theme.SentinelHaptics
import com.sentineldroid.security.ui.theme.SentinelMotion
import com.sentineldroid.security.ui.theme.StaggeredReveal
import com.sentineldroid.security.ui.theme.glassTextFieldColors
import com.sentineldroid.security.ui.theme.liquidGlassSurface
import com.sentineldroid.security.ui.theme.settledThreatRim
import com.sentineldroid.security.ui.theme.singleSpecularSweep
import com.sentineldroid.security.ui.theme.tactileScale
import com.sentineldroid.security.ui.theme.travelingBorderSheen
import com.sentineldroid.security.vpn.BlockCategory
import com.sentineldroid.security.vpn.DnsCache
import com.sentineldroid.security.vpn.DnsLogEntry
import com.sentineldroid.security.vpn.DoHResolver
import com.sentineldroid.security.vpn.DohBenchmarkItem
import com.sentineldroid.security.vpn.DohStats
import com.sentineldroid.security.vpn.FirewallState
import com.sentineldroid.security.vpn.FirewallUiState
import kotlinx.coroutines.launch

@OptIn(ExperimentalLayoutApi::class, ExperimentalFoundationApi::class)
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
    val view = LocalView.current
    val motionEnv = LocalSentinelMotionEnv.current
    val scope = rememberCoroutineScope()
    val listState = rememberLazyListState()

    // 0 = Nhật ký (instant visibility), 1 = Bộ lọc & QC, 2 = DoH & VPN
    var section by rememberSaveable { mutableIntStateOf(0) }

    var ruleMode by rememberSaveable { mutableIntStateOf(0) }
    var domainInput by remember { mutableStateOf("") }
    var customDomains by remember { mutableStateOf(prefs.getCustomBlockedDomains().sorted()) }
    var allowedDomains by remember { mutableStateOf(prefs.getCustomAllowedDomains().sorted()) }
    var selectedDns by remember { mutableStateOf(prefs.upstreamDns) }
    var customDohInput by remember { mutableStateOf(prefs.customDohUrl) }
    var showCustomDohEditor by rememberSaveable { mutableStateOf(prefs.customDohUrl.isNotBlank()) }
    var splitSearch by rememberSaveable { mutableStateOf("") }
    var bypassPackages by remember { mutableStateOf(prefs.getVpnBypassPackages()) }
    var logFilter by rememberSaveable { mutableIntStateOf(0) }
    var logSearch by rememberSaveable { mutableStateOf("") }
    var expandedLogId by remember { mutableStateOf<Long?>(null) }

    // Accordions for clean uncluttered layout
    var openFilterAdv by rememberSaveable { mutableStateOf(false) }
    var openCustomRules by rememberSaveable { mutableStateOf(false) }
    var openDnsSecurity by rememberSaveable { mutableStateOf(true) }
    var openVpnSplit by rememberSaveable { mutableStateOf(false) }

    val cacheStats by DnsCache.stats.collectAsStateWithLifecycle()

    // Baseline log ID on mount so historical rows remain calm while newly arriving blocked domains
    // receive a one-shot muted crimson/amber hairline settle without re-flashing on scroll.
    val initialMaxLogId = remember { firewallState.logs.maxOfOrNull { it.id } ?: 0L }
    val animatedArrivalIds = remember { mutableSetOf<Long>() }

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

    // Non-hijacking scroll tracking: when user scrolls down into the log feed,
    // LazyColumn preserves their key anchor and we expose a subtle pill to jump to newest on demand.
    val userScrolledIntoFeed by remember {
        derivedStateOf {
            section == 0 && (
                listState.firstVisibleItemIndex > 3 ||
                    (listState.firstVisibleItemIndex == 3 && listState.firstVisibleItemScrollOffset > 32)
                )
        }
    }
    var lastSeenTopLogId by remember { mutableLongStateOf(filteredLogs.firstOrNull()?.id ?: initialMaxLogId) }
    val latestFilteredId = filteredLogs.firstOrNull()?.id ?: 0L
    LaunchedEffect(userScrolledIntoFeed, latestFilteredId) {
        if (!userScrolledIntoFeed && latestFilteredId > 0L) {
            lastSeenTopLogId = latestFilteredId
        }
        if (animatedArrivalIds.size > 400) {
            animatedArrivalIds.clear()
        }
    }
    val unseenNewLogsCount = remember(filteredLogs, lastSeenTopLogId, userScrolledIntoFeed) {
        if (!userScrolledIntoFeed) 0 else filteredLogs.count { it.id > lastSeenTopLogId }
    }

    val filteredSplitApps = remember(auditedApps, splitSearch, bypassPackages) {
        val q = splitSearch.trim().lowercase()
        val list = if (q.isEmpty()) auditedApps else auditedApps.filter {
            it.appName.lowercase().contains(q) || it.packageName.lowercase().contains(q)
        }
        list.sortedByDescending { it.packageName in bypassPackages }
    }

    val targetMasterAccent = when {
        firewallState.isRunning && firewallState.isFilteringPaused -> SentinelColors.SignalAmber
        firewallState.isRunning -> SentinelColors.SignalEmerald
        else -> SentinelColors.SignalCyan
    }
    val masterAccent by animateColorAsState(
        targetValue = targetMasterAccent,
        animationSpec = tween(
            durationMillis = if (motionEnv.reducedMotion) {
                SentinelMotion.DURATION_REDUCED_FADE_MS
            } else {
                SentinelMotion.DURATION_SNAPPY_ENTER_MS
            },
            easing = SentinelMotion.VelvetEnterEasing
        ),
        label = "fw_master_accent"
    )

    Box(modifier = Modifier.fillMaxSize()) {
        LazyColumn(
            state = listState,
            contentPadding = PaddingValues(horizontal = 14.dp, vertical = 10.dp),
            verticalArrangement = Arrangement.spacedBy(10.dp)
        ) {
            // Compact Master VPN Control Card (always visible at top)
            item(key = "fw_master") {
                LiquidGlassCard(
                    modifier = Modifier
                        .fillMaxWidth()
                        .singleSpecularSweep(
                            triggerKey = firewallState.isRunning,
                            activeGate = firewallState.isRunning,
                            tint = SentinelColors.SignalEmerald
                        ),
                    accentTint = masterAccent,
                    strongRim = true
                ) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Column(Modifier.weight(1f)) {
                            Row(
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.spacedBy(7.dp)
                            ) {
                                PulseStatusDot(
                                    active = firewallState.isRunning,
                                    color = masterAccent,
                                    modifier = Modifier.size(13.dp)
                                )
                                Text("Tường lửa DNS", style = MaterialTheme.typography.titleLarge, color = SentinelColors.TextPrimary)
                            }
                            val hostLabel = if (dohEnabled) {
                                prefs.activeDohEndpoint().removePrefix("https://").substringBefore("/")
                            } else {
                                "$selectedDns (UDP)"
                            }
                            Text(
                                text = if (firewallState.isRunning) "$hostLabel • Cache ${cacheStats.hitRatePercent()}%" else "Tường lửa cục bộ đang tắt",
                                style = MaterialTheme.typography.labelMedium.copy(fontFeatureSettings = "tnum"),
                                color = if (firewallState.isRunning) masterAccent else SentinelColors.TextSecondary,
                                fontFamily = FontFamily.Monospace,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis
                            )
                        }
                        Spacer(Modifier.width(8.dp))
                        LiquidGlassButton(
                            onClick = {
                                if (firewallState.isRunning) {
                                    SentinelHaptics.reject(view)
                                } else {
                                    SentinelHaptics.confirm(view)
                                }
                                onToggleVpn()
                            },
                            accent = if (firewallState.isRunning) SentinelColors.SignalRed else SentinelColors.SignalEmerald,
                            contentColor = if (firewallState.isRunning) SentinelColors.BgCanvas else SentinelColors.OnSignalEmerald
                        ) {
                            Icon(Icons.Rounded.PowerSettingsNew, contentDescription = null, modifier = Modifier.size(16.dp))
                            Spacer(Modifier.width(4.dp))
                            Text(if (firewallState.isRunning) "Dừng" else "Bật", fontWeight = FontWeight.SemiBold)
                        }
                    }

                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        GlassMetricCounterTile("Truy vấn", firewallState.totalQueries, SentinelColors.SignalCyan, Modifier.weight(1f))
                        GlassMetricCounterTile("Đã chặn", firewallState.blockedQueries, SentinelColors.SignalAmber, Modifier.weight(1f))
                        GlassMetricTile("DoH", if (dohStats.avgLatencyMs > 0L) "${dohStats.avgLatencyMs}ms" else "--", SentinelColors.SignalEmerald, Modifier.weight(1f))
                    }

                    AnimatedVisibility(
                        visible = firewallState.isRunning,
                        enter = SentinelMotion.sectionExpandEnter(motionEnv.reducedMotion),
                        exit = SentinelMotion.sectionExpandExit(motionEnv.reducedMotion)
                    ) {
                        LiquidGlassTonalButton(
                            onClick = {
                                SentinelHaptics.tick(view)
                                onPauseResumeAds()
                            },
                            accent = if (firewallState.isFilteringPaused) SentinelColors.SignalEmerald else SentinelColors.SignalAmber,
                            modifier = Modifier.fillMaxWidth()
                        ) {
                            Icon(
                                imageVector = if (firewallState.isFilteringPaused) Icons.Rounded.PlayCircleOutline else Icons.Rounded.PauseCircleOutline,
                                contentDescription = null,
                                tint = if (firewallState.isFilteringPaused) SentinelColors.SignalEmerald else SentinelColors.SignalAmber,
                                modifier = Modifier.size(16.dp)
                            )
                            Spacer(Modifier.width(6.dp))
                            Text(
                                text = if (firewallState.isFilteringPaused) "Đang nghỉ QC — Bấm lọc lại" else "Tạm nghỉ chặn QC 5 phút",
                                style = MaterialTheme.typography.labelMedium,
                                color = SentinelColors.TextPrimary
                            )
                        }
                    }
                }
            }

            // Clean 3-Section Liquid Glass Segmented Switcher
            item(key = "fw_segment") {
                LiquidGlassSegmentedBar(
                    items = listOf("Nhật ký", "Bộ lọc", "DoH & VPN"),
                    selectedIndex = section,
                    onSelect = { section = it },
                    accent = when (section) {
                        0 -> SentinelColors.SignalCyan
                        1 -> SentinelColors.SignalAmber
                        else -> SentinelColors.SignalEmerald
                    }
                )
            }

            when (section) {
                // ── SECTION 0: LIVE DNS LOGS ─────────────────────────────────────
                0 -> {
                    item(key = "fw_log_controls") {
                        LiquidGlassCard(
                            modifier = Modifier.fillMaxWidth(),
                            accentTint = SentinelColors.SignalCyan
                        ) {
                            Row(
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.spacedBy(4.dp)
                            ) {
                                OutlinedTextField(
                                    value = logSearch,
                                    onValueChange = { logSearch = it },
                                    placeholder = { Text("Tìm tên miền, IP...", style = MaterialTheme.typography.bodyMedium) },
                                    leadingIcon = { Icon(Icons.Rounded.Search, contentDescription = null, tint = SentinelColors.TextSecondary, modifier = Modifier.size(18.dp)) },
                                    trailingIcon = if (logSearch.isNotEmpty()) {
                                        {
                                            IconButton(onClick = {
                                                SentinelHaptics.tick(view)
                                                logSearch = ""
                                            }) {
                                                Icon(Icons.Rounded.Close, contentDescription = "Xóa", tint = SentinelColors.TextSecondary, modifier = Modifier.size(16.dp))
                                            }
                                        }
                                    } else null,
                                    singleLine = true,
                                    shape = RoundedCornerShape(15.dp),
                                    colors = glassTextFieldColors(SentinelColors.SignalCyan),
                                    modifier = Modifier.weight(1f)
                                )
                                IconButton(
                                    onClick = {
                                        SentinelHaptics.tick(view)
                                        FirewallState.setPaused(!firewallState.isPaused)
                                    },
                                    modifier = Modifier.size(40.dp)
                                ) {
                                    Icon(
                                        imageVector = if (firewallState.isPaused) Icons.Rounded.PlayArrow else Icons.Rounded.Pause,
                                        contentDescription = if (firewallState.isPaused) "Tiếp tục" else "Tạm dừng",
                                        tint = if (firewallState.isPaused) SentinelColors.SignalAmber else SentinelColors.TextSecondary
                                    )
                                }
                                IconButton(
                                    onClick = {
                                        SentinelHaptics.tick(view)
                                        FirewallState.clearLogs()
                                    },
                                    modifier = Modifier.size(40.dp)
                                ) {
                                    Icon(Icons.Rounded.DeleteSweep, contentDescription = "Xóa nhật ký", tint = SentinelColors.TextSecondary)
                                }
                            }

                            LazyRow(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                                item { LiquidGlassChip("Tất cả (${firewallState.logs.size})", logFilter == 0, { logFilter = 0 }, accent = SentinelColors.SignalCyan) }
                                item { LiquidGlassChip("Đã chặn (${firewallState.blockedQueries})", logFilter == 1, { logFilter = 1 }, accent = SentinelColors.SignalRed) }
                                item { LiquidGlassChip("QC/Trk (${firewallState.blockedAds + firewallState.blockedTrackers})", logFilter == 2, { logFilter = 2 }, accent = SentinelColors.SignalAmber) }
                                item { LiquidGlassChip("Cho phép", logFilter == 3, { logFilter = 3 }, accent = SentinelColors.SignalEmerald) }
                                item { LiquidGlassChip("DNSSEC (${firewallState.dnssecVerified})", logFilter == 4, { logFilter = 4 }, accent = SentinelColors.SignalViolet) }
                            }
                        }
                    }

                    if (filteredLogs.isEmpty()) {
                        item(key = "fw_log_empty") {
                            LiquidGlassCard(modifier = Modifier.fillMaxWidth(), accentTint = SentinelColors.TextSecondary) {
                                Text(
                                    text = if (firewallState.isRunning) "Chưa có truy vấn nào khớp bộ lọc." else "Bấm 'Bật' ở trên để bắt đầu lọc và xem nhật ký DNS.",
                                    style = MaterialTheme.typography.bodyMedium,
                                    color = SentinelColors.TextSecondary
                                )
                            }
                        }
                    } else {
                        items(filteredLogs, key = { it.id }) { log ->
                            val isFreshArrival = remember(log.id) {
                                log.id > initialMaxLogId && animatedArrivalIds.add(log.id)
                            }
                            val placementModifier = if (motionEnv.reducedMotion) {
                                Modifier
                            } else {
                                Modifier.animateItemPlacement(
                                    animationSpec = SentinelMotion.snappyIntOffsetSpring()
                                )
                            }
                            DnsLogGlassRow(
                                log = log,
                                isExpanded = expandedLogId == log.id,
                                isFreshArrival = isFreshArrival,
                                onToggleExpand = {
                                    SentinelHaptics.tick(view)
                                    expandedLogId = if (expandedLogId == log.id) null else log.id
                                },
                                onToggleRule = {
                                    if (log.blocked) {
                                        SentinelHaptics.confirm(view)
                                        prefs.addCustomAllowedDomain(log.domain)
                                        Toast.makeText(context, "Đã cho phép ${log.domain}", Toast.LENGTH_SHORT).show()
                                    } else {
                                        SentinelHaptics.reject(view)
                                        prefs.addCustomBlockedDomain(log.domain)
                                        Toast.makeText(context, "Đã chặn ${log.domain}", Toast.LENGTH_SHORT).show()
                                    }
                                    customDomains = prefs.getCustomBlockedDomains().sorted()
                                    allowedDomains = prefs.getCustomAllowedDomains().sorted()
                                    DnsCache.clear()
                                },
                                modifier = placementModifier
                            )
                        }
                    }
                }

                // ── SECTION 1: ADBLOCK, TRACKERS & CUSTOM RULES ──────────────────
                1 -> {
                    item(key = "fw_feed_sync") {
                        LiquidGlassCard(
                            modifier = Modifier
                                .fillMaxWidth()
                                .travelingBorderSheen(
                                    active = isUpdatingFeeds,
                                    cornerRadius = 22.dp,
                                    primaryColor = SentinelColors.SignalAmber,
                                    secondaryColor = SentinelColors.SignalCyan
                                ),
                            accentTint = SentinelColors.SignalAmber
                        ) {
                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                horizontalArrangement = Arrangement.SpaceBetween,
                                verticalAlignment = Alignment.CenterVertically
                            ) {
                                Column(Modifier.weight(1f)) {
                                    Text("Bộ lọc trực tuyến", style = MaterialTheme.typography.titleMedium, color = SentinelColors.TextPrimary)
                                    Text(
                                        text = if (feedDomainCount > 0 || adBlockDomainCount > 0) {
                                            "$feedDomainCount mã độc • $adBlockDomainCount QC ($feedLastUpdated)"
                                        } else {
                                            "Chưa tải — bấm Cập nhật để nạp 200k+ luật"
                                        },
                                        style = MaterialTheme.typography.labelMedium.copy(fontFeatureSettings = "tnum"),
                                        color = SentinelColors.TextSecondary
                                    )
                                }
                                Spacer(Modifier.width(8.dp))
                                LiquidGlassTonalButton(
                                    onClick = {
                                        SentinelHaptics.tick(view)
                                        onUpdateFeeds()
                                    },
                                    enabled = !isUpdatingFeeds,
                                    accent = SentinelColors.SignalAmber
                                ) {
                                    if (isUpdatingFeeds) {
                                        PulseStatusDot(
                                            active = true,
                                            color = SentinelColors.SignalAmber,
                                            modifier = Modifier.size(14.dp)
                                        )
                                    } else {
                                        Icon(Icons.Rounded.CloudDownload, contentDescription = null, tint = SentinelColors.SignalAmber, modifier = Modifier.size(16.dp))
                                    }
                                    Spacer(Modifier.width(5.dp))
                                    Text(if (isUpdatingFeeds) "Đang tải" else "Cập nhật", style = MaterialTheme.typography.labelMedium, color = SentinelColors.TextPrimary)
                                }
                            }
                            if (lastFeedDelta != 0) {
                                Text(
                                    text = "Biến động gần nhất: ${if (lastFeedDelta > 0) "+$lastFeedDelta" else "$lastFeedDelta"} domain",
                                    style = MaterialTheme.typography.labelMedium.copy(fontFeatureSettings = "tnum"),
                                    fontFamily = FontFamily.Monospace,
                                    color = SentinelColors.SignalEmerald
                                )
                            }
                            feedStatusMsg?.let { msg ->
                                Text(msg, style = MaterialTheme.typography.labelMedium, color = SentinelColors.SignalCyan)
                            }
                        }
                    }

                    item(key = "fw_filter_core") {
                        LiquidGlassCard(
                            modifier = Modifier.fillMaxWidth(),
                            accentTint = SentinelColors.SignalAmber
                        ) {
                            LiquidGlassSwitchRow(
                                title = "Chặn quảng cáo Web & In-App",
                                subtitle = "OISD + AdGuard DNS + chống browser né VPN",
                                checked = adBlockEnabled,
                                accent = SentinelColors.SignalAmber,
                                onCheckedChange = onToggleAdBlock
                            )
                            HorizontalDivider(color = SentinelColors.GlassRimSoft)
                            LiquidGlassSwitchRow(
                                title = "Chặn Telemetry OEM & SDK",
                                subtitle = "OPPO/ColorOS, Xiaomi, Samsung, AppsFlyer, Adjust",
                                checked = blockTrackerTelemetry,
                                accent = SentinelColors.SignalAmber,
                                onCheckedChange = onToggleTrackerTelemetry
                            )
                            HorizontalDivider(color = SentinelColors.GlassRimSoft)
                            LiquidGlassSwitchRow(
                                title = "Chặn Tracker Mạng XH & Replay",
                                subtitle = "Hotjar, Clarity, FullStory, Mixpanel, Meta/X Pixel",
                                checked = blockSocialTrackers,
                                accent = SentinelColors.SignalViolet,
                                onCheckedChange = onToggleSocialTrackers
                            )
                            HorizontalDivider(color = SentinelColors.GlassRimSoft)
                            LiquidGlassSwitchRow(
                                title = "Lá chắn Gia đình (Cờ bạc / 18+)",
                                subtitle = "Chặn trang cá độ, tài xỉu và nội dung người lớn",
                                checked = familySafeShield,
                                accent = SentinelColors.SignalRed,
                                onCheckedChange = onToggleFamilySafe
                            )
                        }
                    }

                    item(key = "fw_filter_adv") {
                        LiquidGlassAccordion(
                            title = "Tùy chọn lọc nâng cao",
                            subtitle = "Chế độ Strict, Zero-IP và lịch tự cập nhật 24h",
                            expanded = openFilterAdv,
                            onToggle = { openFilterAdv = !openFilterAdv },
                            accentTint = SentinelColors.SignalEmerald
                        ) {
                            LiquidGlassSwitchRow(
                                title = "Chế độ nghiêm ngặt (+ HaGeZi Light)",
                                subtitle = "Tăng cường chặn tracker sâu khi đồng bộ feed",
                                checked = strictAdBlock,
                                accent = SentinelColors.SignalAmber,
                                onCheckedChange = onToggleStrictAdBlock
                            )
                            HorizontalDivider(color = SentinelColors.GlassRimSoft)
                            LiquidGlassSwitchRow(
                                title = "Phản hồi siêu tốc Zero-IP (0.0.0.0)",
                                subtitle = if (zeroIpBlockResponse) "Đóng khung quảng cáo tức thì" else "Trả mã lỗi NXDOMAIN cổ điển",
                                checked = zeroIpBlockResponse,
                                accent = SentinelColors.SignalEmerald,
                                onCheckedChange = onToggleZeroIp
                            )
                            HorizontalDivider(color = SentinelColors.GlassRimSoft)
                            LiquidGlassSwitchRow(
                                title = "Tự động cập nhật Feed mỗi 24 giờ",
                                subtitle = if (autoUpdateFeeds && isAutoUpdateScheduled) {
                                    if (autoUpdateWifiOnly) "Đã hẹn lịch (chỉ Wi-Fi)" else "Đã hẹn lịch (mọi mạng)"
                                } else "Đã tắt",
                                checked = autoUpdateFeeds,
                                accent = SentinelColors.SignalEmerald,
                                onCheckedChange = onToggleAutoUpdate
                            )
                            AnimatedVisibility(
                                visible = autoUpdateFeeds,
                                enter = SentinelMotion.sectionExpandEnter(motionEnv.reducedMotion),
                                exit = SentinelMotion.sectionExpandExit(motionEnv.reducedMotion)
                            ) {
                                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                    LiquidGlassChip("Mọi mạng", !autoUpdateWifiOnly, { onToggleWifiOnly(false) })
                                    LiquidGlassChip("Chỉ Wi-Fi", autoUpdateWifiOnly, { onToggleWifiOnly(true) })
                                }
                            }
                        }
                    }

                    item(key = "fw_custom_rules") {
                        LiquidGlassAccordion(
                            title = "Danh sách tự chặn & Whitelist",
                            subtitle = "${customDomains.size} tự chặn • ${allowedDomains.size} luôn cho phép",
                            expanded = openCustomRules,
                            onToggle = { openCustomRules = !openCustomRules },
                            accentTint = if (ruleMode == 0) SentinelColors.SignalRed else SentinelColors.SignalEmerald
                        ) {
                            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                LiquidGlassChip("Tự chặn (${customDomains.size})", ruleMode == 0, { ruleMode = 0 }, accent = SentinelColors.SignalRed)
                                LiquidGlassChip("Whitelist (${allowedDomains.size})", ruleMode == 1, { ruleMode = 1 }, accent = SentinelColors.SignalEmerald)
                            }
                            Row(
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.spacedBy(8.dp)
                            ) {
                                OutlinedTextField(
                                    value = domainInput,
                                    onValueChange = { domainInput = it },
                                    placeholder = { Text(if (ruleMode == 0) "domain.com, kw:casino" else "domain-cho-phep.com", style = MaterialTheme.typography.bodyMedium) },
                                    singleLine = true,
                                    shape = RoundedCornerShape(15.dp),
                                    colors = glassTextFieldColors(if (ruleMode == 0) SentinelColors.SignalRed else SentinelColors.SignalEmerald),
                                    modifier = Modifier.weight(1f)
                                )
                                LiquidGlassButton(
                                    onClick = {
                                        if (domainInput.isNotBlank()) {
                                            SentinelHaptics.confirm(view)
                                            val count = if (ruleMode == 0) prefs.bulkAddCustomBlocked(domainInput) else prefs.bulkAddCustomAllowed(domainInput)
                                            customDomains = prefs.getCustomBlockedDomains().sorted()
                                            allowedDomains = prefs.getCustomAllowedDomains().sorted()
                                            domainInput = ""
                                            DnsCache.clear()
                                            if (count > 0) Toast.makeText(context, "Đã thêm $count luật", Toast.LENGTH_SHORT).show()
                                        }
                                    },
                                    accent = if (ruleMode == 0) SentinelColors.SignalRed else SentinelColors.SignalEmerald,
                                    contentColor = if (ruleMode == 0) SentinelColors.BgCanvas else SentinelColors.OnSignalEmerald
                                ) {
                                    Text("Thêm", fontWeight = FontWeight.SemiBold)
                                }
                            }
                            val activeList = if (ruleMode == 0) customDomains else allowedDomains
                            val ruleColor = if (ruleMode == 0) SentinelColors.SignalRed else SentinelColors.SignalEmerald
                            if (activeList.isNotEmpty()) {
                                FlowRow(
                                    horizontalArrangement = Arrangement.spacedBy(6.dp),
                                    verticalArrangement = Arrangement.spacedBy(6.dp)
                                ) {
                                    activeList.forEach { d ->
                                        Row(
                                            modifier = Modifier
                                                .clip(RoundedCornerShape(50))
                                                .background(ruleColor.copy(alpha = 0.16f))
                                                .clickable {
                                                    SentinelHaptics.tick(view)
                                                    if (ruleMode == 0) prefs.removeCustomBlockedDomain(d) else prefs.removeCustomAllowedDomain(d)
                                                    customDomains = prefs.getCustomBlockedDomains().sorted()
                                                    allowedDomains = prefs.getCustomAllowedDomains().sorted()
                                                    DnsCache.clear()
                                                }
                                                .padding(horizontal = 10.dp, vertical = 5.dp),
                                            verticalAlignment = Alignment.CenterVertically,
                                            horizontalArrangement = Arrangement.spacedBy(4.dp)
                                        ) {
                                            Text(d, style = MaterialTheme.typography.labelMedium, color = ruleColor, fontFamily = FontFamily.Monospace)
                                            Icon(Icons.Rounded.Close, contentDescription = "Xóa", tint = ruleColor, modifier = Modifier.size(13.dp))
                                        }
                                    }
                                }
                            }
                        }
                    }
                }

                // ── SECTION 2: DOH SERVERS, DNS SECURITY & VPN SPLIT-TUNNEL ──────
                2 -> {
                    item(key = "fw_doh_picker") {
                        LiquidGlassCard(
                            modifier = Modifier
                                .fillMaxWidth()
                                .travelingBorderSheen(
                                    active = isTestingDoh,
                                    cornerRadius = 22.dp,
                                    primaryColor = SentinelColors.SignalEmerald,
                                    secondaryColor = SentinelColors.SignalCyan
                                ),
                            accentTint = SentinelColors.SignalCyan
                        ) {
                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                horizontalArrangement = Arrangement.SpaceBetween,
                                verticalAlignment = Alignment.CenterVertically
                            ) {
                                Text("Máy chủ DoH / DNS", style = MaterialTheme.typography.titleMedium, color = SentinelColors.TextPrimary)
                                LiquidGlassPill(
                                    text = if (dohEnabled) (if (dohStrictMode) "STRICT" else "HTTPS") else "UDP",
                                    color = if (dohEnabled) SentinelColors.SignalEmerald else SentinelColors.SignalAmber
                                )
                            }

                            // Compact preset selector list with tactile press & smooth selection tint
                            SentinelPrefs.DNS_PRESETS.forEach { (ip, label) ->
                                val isSelected = selectedDns == ip && prefs.customDohUrl.isBlank()
                                val bench = dohBenchmarkRanking.firstOrNull { it.ip == ip }
                                val rowInteraction = remember { MutableInteractionSource() }
                                val rowPressed by rowInteraction.collectIsPressedAsState()
                                val rowBg by animateColorAsState(
                                    targetValue = if (isSelected) SentinelColors.SignalEmerald.copy(alpha = 0.14f) else Color.Transparent,
                                    animationSpec = tween(SentinelMotion.DURATION_TACTILE_MS),
                                    label = "dns_preset_bg_$ip"
                                )
                                Row(
                                    modifier = Modifier
                                        .fillMaxWidth()
                                        .heightIn(min = 42.dp)
                                        .tactileScale(pressed = rowPressed, pressedScale = 0.985f)
                                        .clip(RoundedCornerShape(12.dp))
                                        .background(rowBg)
                                        .clickable(
                                            interactionSource = rowInteraction,
                                            indication = null,
                                            onClick = {
                                                SentinelHaptics.tick(view)
                                                selectedDns = ip
                                                prefs.upstreamDns = ip
                                                if (prefs.customDohUrl.isNotBlank()) {
                                                    customDohInput = ""
                                                    prefs.customDohUrl = ""
                                                }
                                            }
                                        )
                                        .padding(horizontal = 8.dp, vertical = 6.dp),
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
                                            contentDescription = null,
                                            tint = if (isSelected) SentinelColors.SignalEmerald else Color.Transparent,
                                            modifier = Modifier.size(16.dp)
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
                                        val bColor = when {
                                            !bench.success -> SentinelColors.SignalRed
                                            bench.latencyMs <= 120L -> SentinelColors.SignalEmerald
                                            bench.latencyMs <= 260L -> SentinelColors.SignalAmber
                                            else -> SentinelColors.SignalRed
                                        }
                                        LiquidGlassPill(text = if (bench.success) "${bench.latencyMs}ms" else "Lỗi", color = bColor)
                                    } else {
                                        Text(
                                            text = ip,
                                            style = MaterialTheme.typography.labelMedium.copy(fontFeatureSettings = "tnum"),
                                            fontFamily = FontFamily.Monospace,
                                            color = SentinelColors.SignalCyan
                                        )
                                    }
                                }
                            }

                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                horizontalArrangement = Arrangement.spacedBy(6.dp)
                            ) {
                                LiquidGlassTonalButton(
                                    onClick = {
                                        SentinelHaptics.tick(view)
                                        onBenchmarkAllDoh()
                                    },
                                    enabled = !isTestingDoh,
                                    accent = SentinelColors.SignalEmerald,
                                    modifier = Modifier.weight(1f)
                                ) {
                                    if (isTestingDoh) {
                                        PulseStatusDot(
                                            active = true,
                                            color = SentinelColors.SignalEmerald,
                                            modifier = Modifier.size(14.dp)
                                        )
                                    } else {
                                        Icon(Icons.Rounded.Bolt, contentDescription = null, tint = SentinelColors.SignalEmerald, modifier = Modifier.size(15.dp))
                                    }
                                    Spacer(Modifier.width(5.dp))
                                    Text(if (isTestingDoh) "Đang đo..." else "Đo tất cả", style = MaterialTheme.typography.labelMedium, color = SentinelColors.TextPrimary)
                                }
                                LiquidGlassTonalButton(
                                    onClick = {
                                        SentinelHaptics.tick(view)
                                        onBenchmarkDoh()
                                    },
                                    enabled = !isTestingDoh,
                                    accent = SentinelColors.SignalCyan,
                                    modifier = Modifier.weight(1f)
                                ) {
                                    Icon(Icons.Rounded.Speed, contentDescription = null, tint = SentinelColors.SignalCyan, modifier = Modifier.size(15.dp))
                                    Spacer(Modifier.width(5.dp))
                                    Text("Thử hiện tại", style = MaterialTheme.typography.labelMedium, color = SentinelColors.TextPrimary)
                                }
                                LiquidGlassTonalButton(
                                    onClick = {
                                        SentinelHaptics.tick(view)
                                        showCustomDohEditor = !showCustomDohEditor
                                    },
                                    accent = SentinelColors.SignalBlue
                                ) {
                                    Icon(Icons.Rounded.Tune, contentDescription = "DoH riêng", tint = SentinelColors.SignalBlue, modifier = Modifier.size(16.dp))
                                }
                            }

                            val fastest = dohBenchmarkRanking.firstOrNull { it.success }
                            if (fastest != null) {
                                LiquidGlassButton(
                                    onClick = {
                                        SentinelHaptics.confirm(view)
                                        selectedDns = fastest.ip
                                        prefs.upstreamDns = fastest.ip
                                        customDohInput = ""
                                        prefs.customDohUrl = ""
                                        DnsCache.clear()
                                        DoHResolver.resetBreaker()
                                        Toast.makeText(context, "Đã chọn ${fastest.ip} (${fastest.latencyMs}ms)", Toast.LENGTH_SHORT).show()
                                    },
                                    modifier = Modifier.fillMaxWidth()
                                ) {
                                    Icon(Icons.Rounded.Bolt, contentDescription = null, modifier = Modifier.size(16.dp))
                                    Spacer(Modifier.width(6.dp))
                                    Text(
                                        text = "Chọn nhanh nhất: ${fastest.ip} (${fastest.latencyMs}ms)",
                                        style = MaterialTheme.typography.labelMedium.copy(fontFeatureSettings = "tnum"),
                                        fontWeight = FontWeight.Bold
                                    )
                                }
                            }

                            AnimatedVisibility(
                                visible = showCustomDohEditor,
                                enter = SentinelMotion.sectionExpandEnter(motionEnv.reducedMotion),
                                exit = SentinelMotion.sectionExpandExit(motionEnv.reducedMotion)
                            ) {
                                Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                                    OutlinedTextField(
                                        value = customDohInput,
                                        onValueChange = { customDohInput = it },
                                        label = { Text("Custom DoH URL (NextDNS / ControlD)", style = MaterialTheme.typography.labelMedium) },
                                        placeholder = { Text("https://dns.nextdns.io/abc123", style = MaterialTheme.typography.bodyMedium) },
                                        singleLine = true,
                                        shape = RoundedCornerShape(15.dp),
                                        colors = glassTextFieldColors(SentinelColors.SignalCyan),
                                        modifier = Modifier.fillMaxWidth()
                                    )
                                    Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                                        LiquidGlassButton(
                                            onClick = {
                                                SentinelHaptics.confirm(view)
                                                prefs.customDohUrl = customDohInput.trim()
                                                DnsCache.clear()
                                                DoHResolver.resetBreaker()
                                                Toast.makeText(context, "Đã lưu DoH tùy chỉnh", Toast.LENGTH_SHORT).show()
                                            },
                                            modifier = Modifier.weight(1f)
                                        ) {
                                            Text("Áp dụng", style = MaterialTheme.typography.labelMedium, fontWeight = FontWeight.SemiBold)
                                        }
                                        if (customDohInput.isNotBlank() || prefs.customDohUrl.isNotBlank()) {
                                            LiquidGlassTonalButton(
                                                onClick = {
                                                    SentinelHaptics.tick(view)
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
                                Text(
                                    text = msg,
                                    style = MaterialTheme.typography.labelMedium.copy(fontFeatureSettings = "tnum"),
                                    fontFamily = FontFamily.Monospace,
                                    color = SentinelColors.SignalEmerald
                                )
                            }
                        }
                    }

                    item(key = "fw_dns_security") {
                        LiquidGlassAccordion(
                            title = "Bảo mật giao thức DNS",
                            subtitle = "DoH Strict, CNAME ẩn, Rebinding, Cache (${cacheStats.entries})",
                            expanded = openDnsSecurity,
                            onToggle = { openDnsSecurity = !openDnsSecurity },
                            accentTint = SentinelColors.SignalCyan
                        ) {
                            LiquidGlassSwitchRow(
                                title = "Mã hóa DoH (TLS Keep-Alive)",
                                subtitle = "Failover 3 tầng + gộp truy vấn trùng",
                                checked = dohEnabled,
                                accent = SentinelColors.SignalCyan,
                                onCheckedChange = onToggleDoh
                            )
                            AnimatedVisibility(
                                visible = dohEnabled,
                                enter = SentinelMotion.sectionExpandEnter(motionEnv.reducedMotion),
                                exit = SentinelMotion.sectionExpandExit(motionEnv.reducedMotion)
                            ) {
                                Column {
                                    HorizontalDivider(color = SentinelColors.GlassRimSoft)
                                    LiquidGlassSwitchRow(
                                        title = "DoH Strict (Cấm hạ cấp UDP 53)",
                                        subtitle = "Không rò rỉ DNS thường nếu mất HTTPS",
                                        checked = dohStrictMode,
                                        accent = SentinelColors.SignalViolet,
                                        onCheckedChange = onToggleDohStrict
                                    )
                                }
                            }
                            HorizontalDivider(color = SentinelColors.GlassRimSoft)
                            LiquidGlassSwitchRow(
                                title = "Bóc tách CNAME ẩn",
                                subtitle = "Chặn tracker/C2 núp bóng bản ghi CNAME",
                                checked = cnameUnmasking,
                                accent = SentinelColors.SignalEmerald,
                                onCheckedChange = onToggleCnameUnmasking
                            )
                            HorizontalDivider(color = SentinelColors.GlassRimSoft)
                            LiquidGlassSwitchRow(
                                title = "Chống DNS Rebinding",
                                subtitle = "Chặn domain công cộng trỏ IP router nội bộ",
                                checked = dnsRebindProtection,
                                accent = SentinelColors.SignalEmerald,
                                onCheckedChange = onToggleDnsRebind
                            )
                            HorizontalDivider(color = SentinelColors.GlassRimSoft)
                            LiquidGlassSwitchRow(
                                title = "Chặn truy vấn DNS ANY",
                                subtitle = "Từ chối truy vấn do thám QTYPE 255",
                                checked = blockAnyQueries,
                                accent = SentinelColors.SignalCyan,
                                onCheckedChange = onToggleBlockAny
                            )
                            HorizontalDivider(color = SentinelColors.GlassRimSoft)
                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                horizontalArrangement = Arrangement.SpaceBetween,
                                verticalAlignment = Alignment.CenterVertically
                            ) {
                                Text(
                                    text = "Cache ${cacheStats.hitRatePercent()}% (${cacheStats.entries}/${DnsCache.MAX_ENTRIES}) • Gộp: ${dohStats.coalescedCount}",
                                    style = MaterialTheme.typography.labelMedium.copy(fontFeatureSettings = "tnum"),
                                    fontFamily = FontFamily.Monospace,
                                    color = SentinelColors.TextSecondary,
                                    modifier = Modifier.weight(1f),
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis
                                )
                                TextButton(onClick = {
                                    SentinelHaptics.tick(view)
                                    DnsCache.clear()
                                }) {
                                    Text("Xóa cache", style = MaterialTheme.typography.labelMedium, color = SentinelColors.SignalCyan)
                                }
                            }
                        }
                    }

                    item(key = "fw_vpn_split") {
                        LiquidGlassAccordion(
                            title = "VPN & Split-Tunneling",
                            subtitle = if (bypassPackages.isEmpty()) "IPv4/IPv6 • Tất cả app đi qua VPN" else "Đang cho ${bypassPackages.size} app bỏ qua VPN",
                            expanded = openVpnSplit,
                            onToggle = { openVpnSplit = !openVpnSplit },
                            accentTint = SentinelColors.SignalEmerald
                        ) {
                            LiquidGlassSwitchRow(
                                title = "Chống rò rỉ DNS IPv6 (Dual-Stack)",
                                subtitle = "Lọc cả DNS IPv6 trên 4G/5G + setMetered(false)",
                                checked = ipv6VpnEnabled,
                                accent = SentinelColors.SignalEmerald,
                                onCheckedChange = onToggleIpv6Vpn
                            )
                            HorizontalDivider(color = SentinelColors.GlassRimSoft)
                            LiquidGlassSwitchRow(
                                title = "Tự khởi động VPN khi bật máy",
                                subtitle = "Hỗ trợ thêm ô bật nhanh 'Liquid Shield' trên Quick Settings",
                                checked = autoStartOnBoot,
                                accent = SentinelColors.SignalEmerald,
                                onCheckedChange = onToggleAutoStartBoot
                            )
                            HorizontalDivider(color = SentinelColors.GlassRimSoft)
                            OutlinedTextField(
                                value = splitSearch,
                                onValueChange = { splitSearch = it },
                                placeholder = { Text("Tìm ứng dụng bỏ qua VPN...", style = MaterialTheme.typography.bodyMedium) },
                                leadingIcon = { Icon(Icons.Rounded.Search, contentDescription = null, tint = SentinelColors.TextSecondary, modifier = Modifier.size(18.dp)) },
                                singleLine = true,
                                shape = RoundedCornerShape(14.dp),
                                colors = glassTextFieldColors(SentinelColors.SignalEmerald),
                                modifier = Modifier.fillMaxWidth()
                            )
                            FlowRow(
                                horizontalArrangement = Arrangement.spacedBy(6.dp),
                                verticalArrangement = Arrangement.spacedBy(6.dp)
                            ) {
                                filteredSplitApps.take(40).forEach { app ->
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
                        }
                    }
                }
            }
        }

        // Calm non-intrusive jump-to-latest pill when new DNS queries arrive while user reads older logs
        AnimatedVisibility(
            visible = unseenNewLogsCount > 0 && userScrolledIntoFeed,
            enter = if (motionEnv.reducedMotion) {
                fadeIn(tween(SentinelMotion.DURATION_REDUCED_FADE_MS))
            } else {
                fadeIn(tween(SentinelMotion.DURATION_POPOVER_ENTER_MS, easing = SentinelMotion.VelvetEnterEasing)) +
                    slideInVertically(tween(SentinelMotion.DURATION_POPOVER_ENTER_MS, easing = SentinelMotion.VelvetEnterEasing)) { -it / 2 }
            },
            exit = if (motionEnv.reducedMotion) {
                fadeOut(tween(SentinelMotion.DURATION_REDUCED_FADE_MS))
            } else {
                fadeOut(tween(SentinelMotion.DURATION_POPOVER_EXIT_MS, easing = SentinelMotion.CrispExitEasing)) +
                    slideOutVertically(tween(SentinelMotion.DURATION_POPOVER_EXIT_MS, easing = SentinelMotion.CrispExitEasing)) { -it / 2 }
            },
            modifier = Modifier
                .align(Alignment.TopCenter)
                .padding(top = 12.dp)
        ) {
            val pillInteraction = remember { MutableInteractionSource() }
            val pillPressed by pillInteraction.collectIsPressedAsState()
            Row(
                modifier = Modifier
                    .tactileScale(pressed = pillPressed)
                    .liquidGlassSurface(
                        shape = RoundedCornerShape(50),
                        accentTint = SentinelColors.SignalCyan,
                        topAlpha = 0.22f,
                        bottomAlpha = 0.08f,
                        strongRim = true
                    )
                    .clickable(
                        interactionSource = pillInteraction,
                        indication = null,
                        onClick = {
                            SentinelHaptics.tick(view)
                            lastSeenTopLogId = latestFilteredId
                            scope.launch {
                                if (motionEnv.reducedMotion) {
                                    listState.scrollToItem(3)
                                } else {
                                    listState.animateScrollToItem(3)
                                }
                            }
                        }
                    )
                    .padding(horizontal = 12.dp, vertical = 6.dp),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(5.dp)
            ) {
                Icon(
                    imageVector = Icons.Rounded.ArrowUpward,
                    contentDescription = null,
                    tint = SentinelColors.SignalCyan,
                    modifier = Modifier.size(14.dp)
                )
                Text(
                    text = "+$unseenNewLogsCount truy vấn mới",
                    style = MaterialTheme.typography.labelMedium.copy(fontFeatureSettings = "tnum"),
                    fontWeight = FontWeight.SemiBold,
                    color = SentinelColors.TextPrimary
                )
            }
        }
    }
}

/**
 * Individual Live DNS Log row with:
 * - One-shot GPU fade/micro-slide insertion for freshly arrived queries
 * - Brief muted crimson/amber 1px hairline accent (`settledThreatRim`) on newly blocked domains
 *   that gracefully settles into glass neutrality (never flashing)
 * - Staggered metadata reveal on expansion (`30ms` step, capped at `180ms`)
 */
@Composable
private fun DnsLogGlassRow(
    log: DnsLogEntry,
    isExpanded: Boolean,
    isFreshArrival: Boolean,
    onToggleExpand: () -> Unit,
    onToggleRule: () -> Unit,
    modifier: Modifier = Modifier
) {
    val motionEnv = LocalSentinelMotionEnv.current
    val density = LocalDensity.current
    val slidePx = with(density) { 6.dp.toPx() }
    val interaction = remember { MutableInteractionSource() }
    val pressed by interaction.collectIsPressedAsState()

    val arrivalProgress = remember(log.id) { Animatable(if (isFreshArrival) 0f else 1f) }
    LaunchedEffect(log.id, isFreshArrival) {
        if (isFreshArrival && arrivalProgress.value < 1f) {
            val dur = if (motionEnv.reducedMotion) {
                SentinelMotion.DURATION_REDUCED_FADE_MS
            } else {
                SentinelMotion.DURATION_SNAPPY_ENTER_MS
            }
            arrivalProgress.animateTo(
                targetValue = 1f,
                animationSpec = tween(durationMillis = dur, easing = SentinelMotion.VelvetEnterEasing)
            )
        }
    }

    val isAdOrTrk = log.blocked && (log.category == BlockCategory.AD || log.category == BlockCategory.TRACKER)
    val domainColor = when {
        isAdOrTrk -> SentinelColors.SignalAmber
        log.blocked -> SentinelColors.SignalRed
        else -> SentinelColors.TextPrimary
    }
    val isCacheLog = !log.blocked && log.reason.contains("[CACHE]")
    val isCoalescedLog = !log.blocked && log.reason.contains("[COALESCED]")
    val isDohLog = !log.blocked && log.reason.contains("[DoH]")
    val badgeColor = when {
        isAdOrTrk -> SentinelColors.SignalAmber
        log.blocked -> SentinelColors.SignalRed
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
        isCoalescedLog -> "GỘP"
        isDohLog -> if (log.dnssec) "SEC" else "DoH"
        else -> "UDP"
    }

    val threatRimAccent = if (isAdOrTrk) SentinelColors.SignalAmber else SentinelColors.SignalRed

    Column(
        modifier = modifier
            .fillMaxWidth()
            .graphicsLayer {
                alpha = arrivalProgress.value
                translationY = if (motionEnv.reducedMotion) 0f else (1f - arrivalProgress.value) * (-slidePx)
            }
            .tactileScale(pressed = pressed, pressedScale = 0.985f)
            .liquidGlassSurface(
                shape = RoundedCornerShape(16.dp),
                accentTint = badgeColor,
                topAlpha = if (isExpanded) 0.15f else 0.11f,
                bottomAlpha = 0.03f,
                strongRim = isExpanded
            )
            .settledThreatRim(
                triggerOnNewBlock = isFreshArrival && log.blocked,
                entryKey = log.id,
                cornerRadius = 16.dp,
                accent = threatRimAccent
            )
            .clickable(
                interactionSource = interaction,
                indication = null,
                onClick = onToggleExpand
            )
            .padding(horizontal = 11.dp, vertical = 8.dp),
        verticalArrangement = Arrangement.spacedBy(5.dp)
    ) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Column(Modifier.weight(1f)) {
                Text(
                    text = log.domain,
                    style = MaterialTheme.typography.bodyMedium,
                    fontWeight = FontWeight.Medium,
                    fontFamily = FontFamily.Monospace,
                    color = domainColor,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis
                )
                val latTag = if (log.latencyMs > 0L) " • ${log.latencyMs}ms" else ""
                Text(
                    text = "${log.timestamp} • ${log.qtype} • ${log.reason}$latTag",
                    style = MaterialTheme.typography.labelMedium.copy(fontFeatureSettings = "tnum"),
                    color = SentinelColors.TextSecondary,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis
                )
            }
            Spacer(Modifier.width(6.dp))
            LiquidGlassPill(text = badgeText, color = badgeColor)
            IconButton(
                onClick = onToggleRule,
                modifier = Modifier.size(34.dp)
            ) {
                Icon(
                    imageVector = if (log.blocked) Icons.Rounded.CheckCircle else Icons.Rounded.Block,
                    contentDescription = if (log.blocked) "Cho phép" else "Chặn",
                    tint = if (log.blocked) SentinelColors.SignalEmerald else SentinelColors.TextSecondary,
                    modifier = Modifier.size(16.dp)
                )
            }
        }
        AnimatedVisibility(
            visible = isExpanded,
            enter = SentinelMotion.sectionExpandEnter(motionEnv.reducedMotion),
            exit = SentinelMotion.sectionExpandExit(motionEnv.reducedMotion)
        ) {
            val detailKey = "${log.id}_$isExpanded"
            var idx = 0
            Column(verticalArrangement = Arrangement.spacedBy(3.dp)) {
                HorizontalDivider(color = SentinelColors.GlassRimSoft)
                if (log.resolvedIps.isNotEmpty()) {
                    val i = idx++
                    StaggeredReveal(index = i, triggerKey = detailKey) {
                        Text(
                            text = "IP: ${log.resolvedIps.joinToString(", ")}",
                            style = MaterialTheme.typography.labelMedium.copy(fontFeatureSettings = "tnum"),
                            fontFamily = FontFamily.Monospace,
                            color = SentinelColors.SignalCyan
                        )
                    }
                }
                if (log.cnames.isNotEmpty()) {
                    val i = idx++
                    StaggeredReveal(index = i, triggerKey = detailKey) {
                        Text(
                            text = "CNAME: ${log.cnames.joinToString(" -> ")}",
                            style = MaterialTheme.typography.labelMedium,
                            fontFamily = FontFamily.Monospace,
                            color = SentinelColors.SignalAmber
                        )
                    }
                }
                StaggeredReveal(index = idx, triggerKey = detailKey) {
                    Text(
                        text = "DNSSEC: ${if (log.dnssec) "Đã xác thực" else "Không"} • Trễ: ${log.latencyMs}ms",
                        style = MaterialTheme.typography.labelMedium.copy(fontFeatureSettings = "tnum"),
                        fontFamily = FontFamily.Monospace,
                        color = SentinelColors.TextSecondary
                    )
                }
            }
        }
    }
}
