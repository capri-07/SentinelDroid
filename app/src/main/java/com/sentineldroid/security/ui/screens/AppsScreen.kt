package com.sentineldroid.security.ui.screens

import androidx.compose.animation.AnimatedVisibility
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
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Close
import androidx.compose.material.icons.rounded.ContentCopy
import androidx.compose.material.icons.rounded.Delete
import androidx.compose.material.icons.rounded.Radar
import androidx.compose.material.icons.rounded.Refresh
import androidx.compose.material.icons.rounded.Search
import androidx.compose.material.icons.rounded.Security
import androidx.compose.material.icons.rounded.Settings
import androidx.compose.material.icons.rounded.VpnKey
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.LinearProgressIndicator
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
import androidx.compose.ui.platform.LocalContext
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
import com.sentineldroid.security.ui.theme.LiquidGlassSwitchRow
import com.sentineldroid.security.ui.theme.LiquidGlassTonalButton
import com.sentineldroid.security.ui.theme.SentinelColors
import com.sentineldroid.security.ui.theme.SentinelSpacing
import com.sentineldroid.security.ui.theme.glassTextFieldColors
import com.sentineldroid.security.ui.theme.liquidGlassSurface
import com.sentineldroid.security.ui.theme.riskColor

@OptIn(ExperimentalLayoutApi::class)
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

    LazyColumn(
        contentPadding = PaddingValues(horizontal = SentinelSpacing.lg, vertical = SentinelSpacing.md),
        verticalArrangement = Arrangement.spacedBy(SentinelSpacing.sm)
    ) {
        item(key = "apps_header") {
            LiquidGlassCard(
                modifier = Modifier.fillMaxWidth(),
                accentTint = SentinelColors.SignalCyan,
                strongRim = true
            ) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Column(Modifier.weight(1f)) {
                        Text("Kiểm toán ứng dụng", style = MaterialTheme.typography.titleLarge, color = SentinelColors.TextPrimary)
                        val hiddenCount = apps.count { it.isHiddenIcon }
                        Text(
                            text = "${apps.size} app • ${apps.count { it.isSideloaded }} sideload" +
                                (if (hiddenCount > 0) " • $hiddenCount ẩn icon" else ""),
                            style = MaterialTheme.typography.labelMedium,
                            color = SentinelColors.TextSecondary
                        )
                    }
                    IconButton(onClick = onRefresh, modifier = Modifier.size(44.dp)) {
                        Icon(Icons.Rounded.Refresh, contentDescription = "Quét lại ứng dụng", tint = SentinelColors.SignalEmerald)
                    }
                }

                // Batch Deep Scan for high-risk & sideloaded apps
                LiquidGlassTonalButton(
                    onClick = onBatchScanRisky,
                    enabled = !isBatchScanning && !isLoading && apps.isNotEmpty(),
                    accent = SentinelColors.SignalViolet,
                    modifier = Modifier.fillMaxWidth()
                ) {
                    if (isBatchScanning) {
                        CircularProgressIndicator(modifier = Modifier.size(16.dp), strokeWidth = 2.dp, color = SentinelColors.SignalViolet)
                    } else {
                        Icon(Icons.Rounded.Radar, contentDescription = null, tint = SentinelColors.SignalViolet, modifier = Modifier.size(18.dp))
                    }
                    Spacer(Modifier.width(8.dp))
                    Text(
                        text = if (isBatchScanning) "Đang quét sâu DEX & IOC hàng loạt..." else "Quét sâu nhanh các app rủi ro / sideload",
                        style = MaterialTheme.typography.labelMedium,
                        fontWeight = FontWeight.SemiBold,
                        color = SentinelColors.TextPrimary
                    )
                }

                if (isBatchScanning) {
                    LinearProgressIndicator(
                        progress = { batchProgress.coerceIn(0f, 1f) },
                        modifier = Modifier.fillMaxWidth(),
                        color = SentinelColors.SignalViolet,
                        trackColor = SentinelColors.GlassRimSoft
                    )
                }

                batchSummaryMsg?.let { msg ->
                    Text(msg, style = MaterialTheme.typography.labelMedium, color = SentinelColors.SignalCyan)
                }

                OutlinedTextField(
                    value = searchQuery,
                    onValueChange = { searchQuery = it },
                    placeholder = { Text("Tìm tên app hoặc package...", style = MaterialTheme.typography.bodyMedium) },
                    leadingIcon = { Icon(Icons.Rounded.Search, contentDescription = null, tint = SentinelColors.TextSecondary, modifier = Modifier.size(18.dp)) },
                    trailingIcon = if (searchQuery.isNotEmpty()) {
                        {
                            IconButton(onClick = { searchQuery = "" }) {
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
                    LiquidGlassChip("Tất cả (${apps.size})", filterMode == 0, { filterMode = 0 }, accent = SentinelColors.SignalCyan)
                    LiquidGlassChip(
                        "Rủi ro (${apps.count { it.riskLevel == RiskLevel.HIGH || it.riskLevel == RiskLevel.CRITICAL }})",
                        filterMode == 1,
                        { filterMode = 1 },
                        accent = SentinelColors.SignalRed
                    )
                    LiquidGlassChip(
                        "Sideload (${apps.count { it.isSideloaded }})",
                        filterMode == 2,
                        { filterMode = 2 },
                        accent = SentinelColors.SignalAmber
                    )
                    LiquidGlassChip(
                        "Ẩn/Debug (${apps.count { it.isHiddenIcon || it.isDebugCert }})",
                        filterMode == 3,
                        { filterMode = 3 },
                        accent = SentinelColors.SignalViolet
                    )
                    LiquidGlassChip(
                        "Bypass VPN (${bypassPackages.size})",
                        filterMode == 4,
                        { filterMode = 4 },
                        accent = SentinelColors.SignalEmerald
                    )
                }

                HorizontalDivider(color = SentinelColors.GlassRimSoft)
                LiquidGlassSwitchRow(
                    title = "Bao gồm ứng dụng hệ thống (OEM)",
                    subtitle = if (includeSystem) "Đang quét cả app cài sẵn của hệ điều hành" else "Chỉ quét ứng dụng người dùng tự cài",
                    checked = includeSystem,
                    accent = SentinelColors.SignalCyan,
                    onCheckedChange = onToggleIncludeSystem
                )
            }
        }

        if (isLoading) {
            item(key = "apps_loading") {
                Box(Modifier.fillMaxWidth().padding(SentinelSpacing.xl), contentAlignment = Alignment.Center) {
                    CircularProgressIndicator(color = SentinelColors.SignalEmerald)
                }
            }
        } else if (filtered.isEmpty()) {
            item(key = "apps_empty") {
                LiquidGlassCard(modifier = Modifier.fillMaxWidth(), accentTint = SentinelColors.TextSecondary) {
                    Text(
                        "Không có ứng dụng nào khớp bộ lọc.",
                        style = MaterialTheme.typography.bodyMedium,
                        color = SentinelColors.TextSecondary,
                        modifier = Modifier.padding(vertical = SentinelSpacing.sm)
                    )
                }
            }
        } else {
            items(filtered, key = { it.packageName }) { app ->
                val color = riskColor(app.riskLevel)
                val expanded = expandedPkg == app.packageName
                val isBypassed = app.packageName in bypassPackages

                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .liquidGlassSurface(
                            shape = RoundedCornerShape(20.dp),
                            accentTint = color,
                            topAlpha = if (expanded) 0.19f else 0.12f,
                            bottomAlpha = 0.04f,
                            strongRim = expanded
                        )
                        .clickable { expandedPkg = if (expanded) null else app.packageName }
                        .padding(SentinelSpacing.md),
                    verticalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Box(
                            modifier = Modifier
                                .width(4.dp)
                                .height(42.dp)
                                .clip(RoundedCornerShape(4.dp))
                                .background(color)
                        )
                        Spacer(Modifier.width(12.dp))
                        Column(Modifier.weight(1f)) {
                            Text(
                                text = app.appName,
                                style = MaterialTheme.typography.titleMedium,
                                color = SentinelColors.TextPrimary,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis
                            )
                            Text(
                                text = "${app.packageName} • SDK ${app.targetSdk}",
                                style = MaterialTheme.typography.labelMedium,
                                fontFamily = FontFamily.Monospace,
                                color = SentinelColors.TextSecondary,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis
                            )
                        }
                        Spacer(Modifier.width(8.dp))
                        LiquidGlassPill(text = "${app.riskScore}", color = color)
                    }

                    // Compact status indicator badges
                    val hasBadges = app.grantedRiskyPermissions.isNotEmpty() || app.isHiddenIcon || app.isDebugCert || isBypassed
                    if (hasBadges) {
                        FlowRow(
                            horizontalArrangement = Arrangement.spacedBy(6.dp),
                            verticalArrangement = Arrangement.spacedBy(4.dp)
                        ) {
                            if (app.grantedRiskyPermissions.isNotEmpty()) {
                                LiquidGlassPill(text = "ĐÃ CẤP ${app.grantedRiskyPermissions.size} QUYỀN", color = SentinelColors.SignalAmber)
                            }
                            if (app.isHiddenIcon) {
                                LiquidGlassPill(text = "ẨN ICON", color = SentinelColors.SignalRed)
                            }
                            if (app.isDebugCert) {
                                LiquidGlassPill(text = "DEBUG CERT", color = SentinelColors.SignalRed)
                            }
                            if (isBypassed) {
                                LiquidGlassPill(text = "BYPASS VPN", color = SentinelColors.SignalCyan)
                            }
                        }
                    }

                    AnimatedVisibility(visible = expanded) {
                        Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                            HorizontalDivider(color = SentinelColors.GlassRimSoft)
                            Text(
                                text = "Phiên bản: ${app.versionName} • Nguồn: ${app.installer}",
                                style = MaterialTheme.typography.labelMedium,
                                color = SentinelColors.TextSecondary
                            )
                            if (app.certSubject.isNotBlank()) {
                                Text(
                                    text = "Chứng chỉ: ${app.certSubject}",
                                    style = MaterialTheme.typography.labelMedium,
                                    fontFamily = FontFamily.Monospace,
                                    color = if (app.isDebugCert) SentinelColors.SignalRed else SentinelColors.TextSecondary,
                                    maxLines = 2,
                                    overflow = TextOverflow.Ellipsis
                                )
                            }
                            Text(
                                text = "APK SHA-256: ${app.apkSha256.take(24)}...",
                                style = MaterialTheme.typography.labelMedium,
                                fontFamily = FontFamily.Monospace,
                                color = SentinelColors.SignalCyan
                            )
                            if (app.reasons.isNotEmpty()) {
                                app.reasons.forEach { reason ->
                                    Text("• $reason", style = MaterialTheme.typography.labelMedium, color = SentinelColors.SignalAmber)
                                }
                            }
                            if (app.riskyPermissions.isNotEmpty()) {
                                Text(
                                    text = "Quyền nhạy cảm: ${app.riskyPermissions.joinToString(", ")}",
                                    style = MaterialTheme.typography.labelMedium,
                                    color = SentinelColors.TextPrimary
                                )
                            }

                            FlowRow(
                                horizontalArrangement = Arrangement.spacedBy(6.dp),
                                verticalArrangement = Arrangement.spacedBy(6.dp)
                            ) {
                                LiquidGlassChip(
                                    label = "Quét sâu APK",
                                    selected = true,
                                    onClick = { onDeepScanApp(app.packageName) },
                                    accent = SentinelColors.SignalEmerald,
                                    leadingIcon = Icons.Rounded.Security
                                )
                                LiquidGlassChip(
                                    label = if (isBypassed) "Bỏ Bypass VPN" else "Bỏ qua VPN",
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
                                        label = "Gỡ cài đặt",
                                        selected = false,
                                        onClick = { promptUninstallApp(context, app.packageName) },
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
