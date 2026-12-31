package com.sentineldroid.security.ui.components

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.net.Uri
import android.os.Build
import android.provider.Settings
import android.widget.Toast
import androidx.compose.animation.core.RepeatMode
import androidx.compose.animation.core.animateFloat
import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.animation.core.infiniteRepeatable
import androidx.compose.animation.core.rememberInfiniteTransition
import androidx.compose.animation.core.tween
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.CornerRadius
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.unit.dp
import com.sentineldroid.security.BuildConfig
import com.sentineldroid.security.posture.PostureReport
import com.sentineldroid.security.scanner.AuditedApp
import com.sentineldroid.security.scanner.RiskLevel
import com.sentineldroid.security.ui.theme.SentinelColors
import com.sentineldroid.security.ui.theme.SentinelSpacing
import com.sentineldroid.security.vpn.DnsCache
import com.sentineldroid.security.vpn.DohStats
import com.sentineldroid.security.vpn.FirewallUiState
import org.json.JSONArray
import org.json.JSONObject

fun openAppSettings(context: Context, packageName: String) {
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

fun promptUninstallApp(context: Context, packageName: String) {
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

fun copyText(context: Context, label: String, text: String) {
    val cb = context.getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager
    cb?.setPrimaryClip(ClipData.newPlainText(label, text))
    Toast.makeText(context, "Đã sao chép $label", Toast.LENGTH_SHORT).show()
}

@Composable
fun KeyValueMonoRow(label: String, value: String) {
    Column {
        Text(label, style = MaterialTheme.typography.labelMedium, color = SentinelColors.TextSecondary)
        Text(value, style = MaterialTheme.typography.bodyMedium, fontFamily = FontFamily.Monospace, color = SentinelColors.SignalCyan)
    }
}

@Composable
fun EntropyGauge(entropy: Double) {
    val ratio by animateFloatAsState(
        targetValue = (entropy / 8.0).toFloat().coerceIn(0f, 1f),
        animationSpec = tween(360),
        label = "entropy_meter"
    )
    val isHighEntropy = entropy > 7.65
    val pulseTransition = rememberInfiniteTransition(label = "entropy_pulse")
    val pulseAlpha by pulseTransition.animateFloat(
        initialValue = 0.74f,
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
            val cr = CornerRadius(5.dp.toPx(), 5.dp.toPx())
            drawRoundRect(
                color = SentinelColors.GlassRimSoft,
                size = size,
                cornerRadius = cr
            )
            drawRoundRect(
                brush = Brush.horizontalGradient(
                    colors = listOf(barColor.copy(alpha = 0.75f), barColor)
                ),
                size = Size(size.width * ratio, size.height),
                cornerRadius = cr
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

fun buildJsonReport(
    fw: FirewallUiState,
    dohStats: DohStats,
    dohEnabled: Boolean,
    dohStrictMode: Boolean,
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
    root.put("device", "${Build.MANUFACTURER} ${Build.MODEL} (Android ${Build.VERSION.RELEASE})")
    root.put("postureScore", posture.score)
    root.put("vpnRunning", fw.isRunning)
    root.put("network", fw.activeNetworkLabel)
    root.put("upstreamDns", fw.upstreamDns)
    root.put("dohEnabled", dohEnabled)
    root.put("dohStrictMode", dohStrictMode)
    root.put("dohSuccess", dohStats.successCount)
    root.put("dohFallback", dohStats.fallbackCount)
    root.put("dohCoalesced", dohStats.coalescedCount)
    root.put("dohAvgLatencyMs", dohStats.avgLatencyMs)
    root.put("dnssecVerified", fw.dnssecVerified)
    root.put("dnsCacheHitRatePercent", cacheStats.hitRatePercent())
    root.put("dnsCacheNegativeHits", cacheStats.negativeHits)
    root.put("adBlockEnabled", adBlockEnabled)
    root.put("adBlockDomains", adBlockDomainCount)
    root.put("threatFeedDomains", feedDomainCount)
    root.put("autoUpdateFeeds", autoUpdateFeeds)
    root.put("autoUpdateWifiOnly", autoUpdateWifiOnly)
    root.put("totalQueries", fw.totalQueries)
    root.put("blockedQueries", fw.blockedQueries)
    root.put("blockedAds", fw.blockedAds)
    root.put("blockedTrackers", fw.blockedTrackers)
    root.put("blockedThreats", fw.blockedThreats)

    val checksArr = JSONArray()
    posture.checks.forEach { c ->
        checksArr.put(
            JSONObject()
                .put("title", c.title)
                .put("status", c.status)
                .put("passed", c.passed)
        )
    }
    root.put("postureChecks", checksArr)

    val riskyArr = JSONArray()
    apps.filter { it.riskLevel == RiskLevel.HIGH || it.riskLevel == RiskLevel.CRITICAL }.forEach { a ->
        riskyArr.put(
            JSONObject()
                .put("name", a.appName)
                .put("package", a.packageName)
                .put("score", a.riskScore)
                .put("sideloaded", a.isSideloaded)
                .put("hiddenIcon", a.isHiddenIcon)
                .put("debugCert", a.isDebugCert)
                .put("grantedPerms", JSONArray(a.grantedRiskyPermissions))
        )
    }
    root.put("highRiskApps", riskyArr)
    return root.toString(2)
}
