package com.sentineldroid.security.ui.screens

import androidx.compose.animation.AnimatedVisibility
import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.animation.core.tween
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
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.LazyRow
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Android
import androidx.compose.material.icons.rounded.Close
import androidx.compose.material.icons.rounded.ContentCopy
import androidx.compose.material.icons.rounded.Delete
import androidx.compose.material.icons.rounded.Radar
import androidx.compose.material.icons.rounded.Refresh
import androidx.compose.material.icons.rounded.Search
import androidx.compose.material.icons.rounded.Security
import androidx.compose.material.icons.rounded.Settings
import androidx.compose.material.icons.rounded.VpnKey
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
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
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.TransformOrigin
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalView
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import com.sentineldroid.security.data.SentinelPrefs
import com.sentineldroid.security.scanner.AuditedApp
import com.sentineldroid.security.scanner.RiskLevel
import com.sentineldroid.security.ui.components.copyText
import com.sentineldroid.security.ui.components.openAppSettings
import com.sentineldroid.security.ui.components.promptUninstallApp
import com.sentineldroid.security.ui.theme.LiquidGlassCard
import com.sentineldroid.security.ui.theme.LiquidGlassChip
import com.sentineldroid.security.ui.theme.LiquidGlassPill
import com.sentineldroid.security.ui.theme.LocalSentinelMotionEnv
import com.sentineldroid.security.ui.theme.PulseStatusDot
import com.sentineldroid.security.ui.theme.SentinelColors
import com.sentineldroid.security.ui.theme.SentinelHaptics
import com.sentineldroid.security.ui.theme.SentinelMotion
import com.sentineldroid.security.ui.theme.StaggeredReveal
import com.sentineldroid.security.ui.theme.glassTextFieldColors
import com.sentineldroid.security.ui.theme.liquidGlassSurface
import com.sentineldroid.security.ui.theme.riskColor
import com.sentineldroid.security.ui.theme.tactileScale
import com.sentineldroid.security.ui.theme.travelingBorderSheen
import kotlin.math.roundToInt

@OptIn(ExperimentalLayoutApi::class, ExperimentalFoundationApi::class)
@Composable
fun AppsScreen(
    apps: List<AuditedApp>,
    isLoading: Boolean,
    includeSystem: Boolean,
    isBatchScanning: Boolean,
    batchProgress: Float,
    batchSummaryMsg: String?,
    onBatchScanRisky: () -> Unit,
    onToggleIncludeSystem: (Boolean) -> Unit,
    prefs: SentinelPrefs,
    onReloadVpn: () -> Unit,
    onDeepScanApp: (String) -> Unit,
    onRefresh: () -> Unit
) {
    val context = LocalContext.current
    val view = LocalView.current
    val motionEnv = LocalSentinelMotionEnv.current
    var filterMode by rememberSaveable { mutableIntStateOf(0) }
    var searchQuery by rememberSaveable { mutableStateOf("") }
    var expandedPkg by rememberSaveable { mutableStateOf<String?>(null) }
    var bypassPackages by remember { mutableStateOf(prefs.getVpnBypassPackages()) }

    val filtered = remember(apps, filterMode, searchQuery, bypassPackages) {
        val base = when (filterMode) {
            1 -> apps.filter { it.riskLevel == RiskLevel.HIGH || it.riskLevel == RiskLevel.CRITICAL }
            2 -> apps.filter { it.isSideloaded }
            3 -> apps.filter { it.isHiddenIcon || it.isDebugCert }
            4 -> apps.filter { it.packageName in bypassPackages }
            else -> apps
        }
        val q = searchQuery.trim().lowercase()
        if (q.isEmpty()) base else base.filter {
            it.appName.lowercase().contains(q) || it.packageName.lowercase().contains(q)
        }
    }

    val animatedBatchProgress by animateFloatAsState(
        targetValue = batchProgress.coerceIn(0f, 1f),
        animationSpec = if (motionEnv.reducedMotion) {
            tween(SentinelMotion.DURATION_REDUCED_FADE_MS)
        } else {
            SentinelMotion.fluidSpring()
        },
        label = "apps_batch_progress"
    )

    LazyColumn(
        contentPadding = PaddingValues(horizontal = 14.dp, vertical = 10.dp),
        verticalArrangement = Arrangement.spacedBy(8.dp)
    ) {
        // Ultra-compact Header so installed apps appear immediately on screen
        item(key = "apps_header") {
            LiquidGlassCard(
                modifier = Modifier
                    .fillMaxWidth()
                    .travelingBorderSheen(
                        active = isBatchScanning,
                        cornerRadius = 22.dp,
                        primaryColor = SentinelColors.SignalCyan,
                        secondaryColor = SentinelColors.SignalViolet
                    ),
                accentTint = if (isBatchScanning) SentinelColors.SignalViolet else SentinelColors.SignalCyan,
                strongRim = true
            ) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Column(Modifier.weight(1f)) {
                        Text(
                            text = "Ứng dụng (${apps.size})",
                            style = MaterialTheme.typography.titleLarge.copy(fontFeatureSettings = "tnum"),
                            color = SentinelColors.TextPrimary
                        )
                        Text(
                            text = "${apps.count { it.isSideloaded }} sideload • ${apps.count { it.riskLevel == RiskLevel.HIGH || it.riskLevel == RiskLevel.CRITICAL }} rủi ro cao",
                            style = MaterialTheme.typography.labelMedium.copy(fontFeatureSettings = "tnum"),
                            color = SentinelColors.TextSecondary
                        )
                    }
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        IconButton(
                            onClick = {
                                SentinelHaptics.confirm(view)
                                onBatchScanRisky()
                            },
                            enabled = !isBatchScanning && !isLoading && apps.isNotEmpty(),
                            modifier = Modifier.size(38.dp)
                        ) {
                            if (isBatchScanning) {
                                PulseStatusDot(
                                    active = true,
                                    color = SentinelColors.SignalViolet,
                                    modifier = Modifier.size(16.dp)
                                )
                            } else {
                                Icon(Icons.Rounded.Radar, contentDescription = "Quét sâu hàng loạt", tint = SentinelColors.SignalViolet, modifier = Modifier.size(20.dp))
                            }
                        }
                        IconButton(
                            onClick = {
                                SentinelHaptics.tick(view)
                                onToggleIncludeSystem(!includeSystem)
                            },
                            modifier = Modifier.size(38.dp)
                        ) {
                            Icon(
                                Icons.Rounded.Android,
                                contentDescription = if (includeSystem) "Ẩn app hệ thống" else "Hiện app hệ thống",
                                tint = if (includeSystem) SentinelColors.SignalCyan else SentinelColors.TextSecondary,
                                modifier = Modifier.size(20.dp)
                            )
                        }
                        IconButton(
                            onClick = {
                                SentinelHaptics.tick(view)
                                onRefresh()
                            },
                            modifier = Modifier.size(38.dp)
                        ) {
                            Icon(Icons.Rounded.Refresh, contentDescription = "Làm mới", tint = SentinelColors.SignalEmerald, modifier = Modifier.size(20.dp))
                        }
                    }
                }

                AnimatedVisibility(
                    visible = isBatchScanning,
                    enter = SentinelMotion.sectionExpandEnter(motionEnv.reducedMotion),
                    exit = SentinelMotion.sectionExpandExit(motionEnv.reducedMotion)
                ) {
                    Column(verticalArrangement = Arrangement.spacedBy(5.dp)) {
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            Text(
                                text = "Đang quét sâu IOC ứng dụng rủi ro...",
                                style = MaterialTheme.typography.labelMedium,
                                color = SentinelColors.SignalViolet
                            )
                            Text(
                                text = "${(animatedBatchProgress * 100f).roundToInt()}%",
                                style = MaterialTheme.typography.labelMedium.copy(fontFeatureSettings = "tnum"),
                                fontFamily = FontFamily.Monospace,
                                fontWeight = FontWeight.Bold,
                                color = SentinelColors.SignalCyan
                            )
                        }
                        // Pure GPU scaleX progress bar (zero layout thrashing)
                        Box(
                            modifier = Modifier
                                .fillMaxWidth()
                                .height(4.dp)
                                .clip(RoundedCornerShape(50))
                                .background(SentinelColors.GlassRimSoft)
                        ) {
                            Box(
                                modifier = Modifier
                                    .fillMaxSize()
                                    .graphicsLayer {
                                        scaleX = animatedBatchProgress.coerceAtLeast(0.02f)
                                        transformOrigin = TransformOrigin(0f, 0.5f)
                                    }
                                    .background(
                                        Brush.horizontalGradient(
                                            colors = listOf(
                                                SentinelColors.SignalCyan,
                                                SentinelColors.SignalViolet
                                            )
                                        )
                                    )
                            )
                        }
                    }
                }

                batchSummaryMsg?.let { msg ->
                    Text(
                        text = msg,
                        style = MaterialTheme.typography.labelMedium.copy(fontFeatureSettings = "tnum"),
                        color = SentinelColors.SignalCyan
                    )
                }

                OutlinedTextField(
                    value = searchQuery,
                    onValueChange = { searchQuery = it },
                    placeholder = { Text("Tìm ứng dụng...", style = MaterialTheme.typography.bodyMedium) },
                    leadingIcon = { Icon(Icons.Rounded.Search, contentDescription = null, tint = SentinelColors.TextSecondary, modifier = Modifier.size(18.dp)) },
                    trailingIcon = if (searchQuery.isNotEmpty()) {
                        {
                            IconButton(onClick = {
                                SentinelHaptics.tick(view)
                                searchQuery = ""
                            }) {
                                Icon(Icons.Rounded.Close, contentDescription = "Xóa", tint = SentinelColors.TextSecondary, modifier = Modifier.size(16.dp))
                            }
                        }
                    } else null,
                    singleLine = true,
                    shape = RoundedCornerShape(15.dp),
                    colors = glassTextFieldColors(SentinelColors.SignalCyan),
                    modifier = Modifier.fillMaxWidth()
                )

                // Single horizontal scrollable row of filter chips
                LazyRow(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                    item { LiquidGlassChip("Tất cả", filterMode == 0, { filterMode = 0 }, accent = SentinelColors.SignalCyan) }
                    item {
                        LiquidGlassChip(
                            "Rủi ro (${apps.count { it.riskLevel == RiskLevel.HIGH || it.riskLevel == RiskLevel.CRITICAL }})",
                            filterMode == 1,
                            { filterMode = 1 },
                            accent = SentinelColors.SignalRed
                        )
                    }
                    item { LiquidGlassChip("Sideload (${apps.count { it.isSideloaded }})", filterMode == 2, { filterMode = 2 }, accent = SentinelColors.SignalAmber) }
                    item { LiquidGlassChip("Ẩn/Debug (${apps.count { it.isHiddenIcon || it.isDebugCert }})", filterMode == 3, { filterMode = 3 }, accent = SentinelColors.SignalViolet) }
                    item { LiquidGlassChip("Bypass (${bypassPackages.size})", filterMode == 4, { filterMode = 4 }, accent = SentinelColors.SignalEmerald) }
                }
            }
        }

        if (isLoading) {
            item(key = "apps_loading") {
                LiquidGlassCard(
                    modifier = Modifier
                        .fillMaxWidth()
                        .travelingBorderSheen(
                            active = true,
                            cornerRadius = 22.dp,
                            primaryColor = SentinelColors.SignalEmerald,
                            secondaryColor = SentinelColors.SignalCyan
                        ),
                    accentTint = SentinelColors.SignalCyan
                ) {
                    Row(
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(10.dp)
                    ) {
                        PulseStatusDot(
                            active = true,
                            color = SentinelColors.SignalEmerald,
                            modifier = Modifier.size(16.dp)
                        )
                        Text(
                            text = "Đang kiểm toán chữ ký & quyền ứng dụng đã cài...",
                            style = MaterialTheme.typography.bodyMedium,
                            color = SentinelColors.TextSecondary
                        )
                    }
                }
            }
        } else if (filtered.isEmpty()) {
            item(key = "apps_empty") {
                LiquidGlassCard(modifier = Modifier.fillMaxWidth(), accentTint = SentinelColors.TextSecondary) {
                    Text("Không có ứng dụng nào khớp bộ lọc.", style = MaterialTheme.typography.bodyMedium, color = SentinelColors.TextSecondary)
                }
            }
        } else {
            items(filtered, key = { it.packageName }) { app ->
                val color = riskColor(app.riskLevel)
                val expanded = expandedPkg == app.packageName
                val isBypassed = app.packageName in bypassPackages
                val cardInteraction = remember { MutableInteractionSource() }
                val cardPressed by cardInteraction.collectIsPressedAsState()
                val placementMod = if (motionEnv.reducedMotion) {
                    Modifier
                } else {
                    Modifier.animateItemPlacement(animationSpec = SentinelMotion.snappyIntOffsetSpring())
                }

                Column(
                    modifier = placementMod
                        .fillMaxWidth()
                        .tactileScale(pressed = cardPressed, pressedScale = 0.985f)
                        .liquidGlassSurface(
                            shape = RoundedCornerShape(18.dp),
                            accentTint = color,
                            topAlpha = if (expanded) 0.18f else 0.12f,
                            bottomAlpha = 0.04f,
                            strongRim = expanded
                        )
                        .clickable(
                            interactionSource = cardInteraction,
                            indication = null,
                            onClick = {
                                SentinelHaptics.tick(view)
                                expandedPkg = if (expanded) null else app.packageName
                            }
                        )
                        .padding(horizontal = 12.dp, vertical = 10.dp),
                    verticalArrangement = Arrangement.spacedBy(7.dp)
                ) {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Box(
                            modifier = Modifier
                                .width(3.5.dp)
                                .height(36.dp)
                                .clip(RoundedCornerShape(4.dp))
                                .background(color)
                        )
                        Spacer(Modifier.width(10.dp))
                        Column(Modifier.weight(1f)) {
                            Text(
                                text = app.appName,
                                style = MaterialTheme.typography.titleMedium,
                                color = SentinelColors.TextPrimary,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis
                            )
                            val metaLine = buildString {
                                append(app.installer)
                                if (app.grantedRiskyPermissions.isNotEmpty()) append(" • ${app.grantedRiskyPermissions.size} quyền cấp")
                                if (app.isHiddenIcon) append(" • Ẩn icon")
                                if (app.isDebugCert) append(" • Debug")
                                if (isBypassed) append(" • Bypass")
                            }
                            Text(
                                text = metaLine,
                                style = MaterialTheme.typography.labelMedium.copy(fontFeatureSettings = "tnum"),
                                color = SentinelColors.TextSecondary,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis
                            )
                        }
                        Spacer(Modifier.width(8.dp))
                        LiquidGlassPill(text = "${app.riskScore}", color = color)
                    }

                    AnimatedVisibility(
                        visible = expanded,
                        enter = SentinelMotion.sectionExpandEnter(motionEnv.reducedMotion),
                        exit = SentinelMotion.sectionExpandExit(motionEnv.reducedMotion)
                    ) {
                        val revealKey = "${app.packageName}_$expanded"
                        var revealIdx = 0
                        Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                            HorizontalDivider(color = SentinelColors.GlassRimSoft)
                            val pkgIdx = revealIdx++
                            StaggeredReveal(index = pkgIdx, triggerKey = revealKey) {
                                Text(
                                    text = "${app.packageName} • v${app.versionName} • SDK ${app.targetSdk}",
                                    style = MaterialTheme.typography.labelMedium.copy(fontFeatureSettings = "tnum"),
                                    fontFamily = FontFamily.Monospace,
                                    color = SentinelColors.TextSecondary
                                )
                            }
                            if (app.certSubject.isNotBlank()) {
                                val certIdx = revealIdx++
                                StaggeredReveal(index = certIdx, triggerKey = revealKey) {
                                    Text(
                                        text = "Chứng chỉ: ${app.certSubject}",
                                        style = MaterialTheme.typography.labelMedium,
                                        fontFamily = FontFamily.Monospace,
                                        color = if (app.isDebugCert) SentinelColors.SignalRed else SentinelColors.TextSecondary,
                                        maxLines = 1,
                                        overflow = TextOverflow.Ellipsis
                                    )
                                }
                            }
                            if (app.reasons.isNotEmpty()) {
                                app.reasons.forEach { reason ->
                                    val rIdx = revealIdx++
                                    StaggeredReveal(index = rIdx, triggerKey = revealKey) {
                                        Text("• $reason", style = MaterialTheme.typography.labelMedium, color = SentinelColors.SignalAmber)
                                    }
                                }
                            }
                            if (app.riskyPermissions.isNotEmpty()) {
                                val permIdx = revealIdx++
                                StaggeredReveal(index = permIdx, triggerKey = revealKey) {
                                    Text(
                                        text = "Quyền: ${app.riskyPermissions.joinToString(", ")}",
                                        style = MaterialTheme.typography.labelMedium,
                                        color = SentinelColors.TextPrimary
                                    )
                                }
                            }

                            StaggeredReveal(index = revealIdx, triggerKey = revealKey) {
                                FlowRow(
                                    horizontalArrangement = Arrangement.spacedBy(6.dp),
                                    verticalArrangement = Arrangement.spacedBy(6.dp)
                                ) {
                                    LiquidGlassChip(
                                        label = "Quét sâu",
                                        selected = true,
                                        onClick = {
                                            SentinelHaptics.confirm(view)
                                            onDeepScanApp(app.packageName)
                                        },
                                        accent = SentinelColors.SignalEmerald,
                                        leadingIcon = Icons.Rounded.Security
                                    )
                                    LiquidGlassChip(
                                        label = if (isBypassed) "Bỏ Bypass" else "Bypass VPN",
                                        selected = isBypassed,
                                        onClick = {
                                            prefs.setVpnBypassPackage(app.packageName, !isBypassed)
                                            bypassPackages = prefs.getVpnBypassPackages()
                                            onReloadVpn()
                                        },
                                        accent = SentinelColors.SignalCyan,
                                        leadingIcon = Icons.Rounded.VpnKey
                                    )
                                    LiquidGlassChip(
                                        label = "Cài đặt",
                                        selected = false,
                                        onClick = { openAppSettings(context, app.packageName) },
                                        accent = SentinelColors.SignalBlue,
                                        leadingIcon = Icons.Rounded.Settings
                                    )
                                    LiquidGlassChip(
                                        label = "Copy SHA",
                                        selected = false,
                                        onClick = { copyText(context, "SHA-256", app.apkSha256) },
                                        accent = SentinelColors.TextSecondary,
                                        leadingIcon = Icons.Rounded.ContentCopy
                                    )
                                    if (!app.isSystem) {
                                        LiquidGlassChip(
                                            label = "Gỡ app",
                                            selected = false,
                                            onClick = {
                                                SentinelHaptics.reject(view)
                                                promptUninstallApp(context, app.packageName)
                                            },
                                            accent = SentinelColors.SignalRed,
                                            leadingIcon = Icons.Rounded.Delete
                                        )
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
