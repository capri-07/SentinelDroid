package com.sentineldroid.security.ui.components

import android.content.Intent
import android.net.Uri
import android.widget.Toast
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.CloudDownload
import androidx.compose.material.icons.rounded.OpenInBrowser
import androidx.compose.material.icons.rounded.SystemUpdate
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Icon
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.animation.core.Animatable
import androidx.compose.animation.core.tween
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.window.Dialog
import androidx.compose.ui.window.DialogProperties
import com.sentineldroid.security.BuildConfig
import com.sentineldroid.security.ui.theme.LiquidGlassButton
import com.sentineldroid.security.ui.theme.LiquidGlassCard
import com.sentineldroid.security.ui.theme.LiquidGlassPill
import com.sentineldroid.security.ui.theme.LiquidGlassTonalButton
import com.sentineldroid.security.ui.theme.LocalSentinelMotionEnv
import com.sentineldroid.security.ui.theme.SentinelColors
import com.sentineldroid.security.ui.theme.SentinelMotion
import com.sentineldroid.security.ui.theme.SentinelSpacing
import com.sentineldroid.security.ui.theme.liquidGlassSurface
import com.sentineldroid.security.updater.AppUpdater
import com.sentineldroid.security.updater.UpdateInfo
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.io.File

@Composable
fun AppUpdateSection() {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    val currentVersion = BuildConfig.VERSION_NAME

    var isChecking by remember { mutableStateOf(false) }
    var isDownloading by remember { mutableStateOf(false) }
    var downloadProgress by remember { mutableIntStateOf(0) }
    var updateInfo by remember { mutableStateOf<UpdateInfo?>(null) }
    var downloadedApk by remember { mutableStateOf<File?>(null) }
    var statusText by remember { mutableStateOf<String?>(null) }
    var statusIsError by remember { mutableStateOf(false) }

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
                "CẬP NHẬT ỨNG DỤNG (OTA)",
                style = MaterialTheme.typography.labelMedium,
                fontFamily = FontFamily.Monospace,
                color = SentinelColors.SignalCyan
            )
            LiquidGlassPill(text = "v$currentVersion", color = SentinelColors.SignalEmerald)
        }

        LiquidGlassTonalButton(
            onClick = {
                isChecking = true
                statusText = null
                statusIsError = false
                downloadedApk = null
                scope.launch {
                    val result = withContext(Dispatchers.IO) {
                        AppUpdater.checkLatest(currentVersion)
                    }
                    isChecking = false
                    result.onSuccess { info ->
                        updateInfo = info
                        if (info.isUpdateAvailable) {
                            AppUpdater.savePendingUpdate(context, info)
                            statusText = "Có bản mới v${info.latestVersion}!"
                            statusIsError = false
                        } else if (info.apkUrl == null) {
                            statusText = "Bản v${info.latestVersion} chưa đính kèm file APK."
                            statusIsError = true
                        } else {
                            AppUpdater.clearPendingUpdate(context)
                            statusText = "Bạn đang dùng bản mới nhất (v$currentVersion)."
                            statusIsError = false
                        }
                    }.onFailure { err ->
                        statusText = err.message ?: "Không kiểm tra được bản cập nhật."
                        statusIsError = true
                    }
                }
            },
            enabled = !isChecking && !isDownloading,
            accent = SentinelColors.SignalCyan,
            modifier = Modifier.fillMaxWidth()
        ) {
            if (isChecking) {
                CircularProgressIndicator(
                    modifier = Modifier.size(16.dp),
                    strokeWidth = 2.dp,
                    color = SentinelColors.SignalEmerald
                )
                Spacer(Modifier.width(8.dp))
                Text("Đang kiểm tra bản mới...", color = SentinelColors.TextPrimary)
            } else {
                Icon(
                    imageVector = Icons.Rounded.CloudDownload,
                    contentDescription = null,
                    tint = SentinelColors.SignalCyan,
                    modifier = Modifier.size(18.dp)
                )
                Spacer(Modifier.width(8.dp))
                Text("Kiểm tra bản cập nhật", color = SentinelColors.TextPrimary, fontWeight = FontWeight.Medium)
            }
        }

        val info = updateInfo
        if (info != null && info.isUpdateAvailable) {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .liquidGlassSurface(
                        shape = RoundedCornerShape(18.dp),
                        accentTint = SentinelColors.SignalEmerald,
                        topAlpha = 0.18f,
                        bottomAlpha = 0.06f,
                        strongRim = true
                    )
                    .padding(SentinelSpacing.md),
                verticalArrangement = Arrangement.spacedBy(SentinelSpacing.xs)
            ) {
                val sizeMb = if (info.apkSizeBytes > 0L) {
                    "%.1f MB".format(info.apkSizeBytes / (1024.0 * 1024.0))
                } else {
                    "APK"
                }
                Text(
                    "Bản mới: v${info.latestVersion} ($sizeMb)",
                    style = MaterialTheme.typography.bodyMedium,
                    fontWeight = FontWeight.SemiBold,
                    color = SentinelColors.SignalEmerald
                )
                if (info.releaseNotes.isNotBlank()) {
                    Text(
                        info.releaseNotes,
                        style = MaterialTheme.typography.labelMedium,
                        color = SentinelColors.TextSecondary,
                        maxLines = 6,
                        overflow = TextOverflow.Ellipsis
                    )
                }

                if (isDownloading) {
                    Spacer(Modifier.height(4.dp))
                    LinearProgressIndicator(
                        progress = { downloadProgress / 100f },
                        modifier = Modifier.fillMaxWidth(),
                        color = SentinelColors.SignalEmerald,
                        trackColor = SentinelColors.GlassRimSoft
                    )
                    Text(
                        "Đang tải & xác thực SHA-256: $downloadProgress%",
                        style = MaterialTheme.typography.labelMedium,
                        fontFamily = FontFamily.Monospace,
                        color = SentinelColors.TextSecondary
                    )
                }

                Spacer(Modifier.height(4.dp))
                val readyApk = downloadedApk
                LiquidGlassButton(
                    onClick = {
                        if (readyApk != null && readyApk.exists()) {
                            val opened = AppUpdater.launchInstaller(context, readyApk)
                            if (!opened) {
                                statusText = "Cấp quyền 'Cài đặt ứng dụng không rõ nguồn gốc' rồi bấm lại nút cài."
                                statusIsError = false
                            }
                        } else {
                            isDownloading = true
                            downloadProgress = 0
                            statusText = null
                            statusIsError = false
                            scope.launch {
                                val res = withContext(Dispatchers.IO) {
                                    AppUpdater.downloadAndVerifyApk(context, info) { pct ->
                                        scope.launch(Dispatchers.Main) { downloadProgress = pct }
                                    }
                                }
                                isDownloading = false
                                res.onSuccess { file ->
                                    downloadedApk = file
                                    val opened = AppUpdater.launchInstaller(context, file)
                                    statusText = if (opened) {
                                        "Đã kiểm tra SHA-256 hợp lệ. Đang mở trình cài đặt..."
                                    } else {
                                        "Đã tải xong! Cấp quyền cài ứng dụng rồi bấm 'Cài đặt v${info.latestVersion}'."
                                    }
                                    statusIsError = false
                                }.onFailure { err ->
                                    statusText = err.message ?: "Tải bản cập nhật thất bại."
                                    statusIsError = true
                                }
                            }
                        }
                    },
                    enabled = !isDownloading,
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Text(
                        text = if (readyApk != null && readyApk.exists()) "Cài đặt v${info.latestVersion}" else "Tải & cập nhật v${info.latestVersion}",
                        fontWeight = FontWeight.SemiBold
                    )
                }

                TextButton(
                    onClick = {
                        try {
                            val intent = Intent(Intent.ACTION_VIEW, Uri.parse(info.releasePageUrl)).apply {
                                addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
                            }
                            context.startActivity(intent)
                        } catch (_: Exception) {
                            Toast.makeText(context, "Không mở được trình duyệt", Toast.LENGTH_SHORT).show()
                        }
                    },
                    modifier = Modifier.align(Alignment.End)
                ) {
                    Text("Mở trang GitHub Releases", style = MaterialTheme.typography.labelMedium, color = SentinelColors.SignalCyan)
                }
            }
        }

        if (statusText != null) {
            Text(
                text = statusText!!,
                style = MaterialTheme.typography.labelMedium,
                color = if (statusIsError) SentinelColors.SignalRed else SentinelColors.SignalEmerald
            )
        }
    }
}

/**
 * Mandatory-capable Liquid Glass Update Gate Dialog.
 * When info.mandatory == true (default for every new release), users cannot dismiss or skip
 * until they update to the latest version.
 */
@Composable
fun AppUpdateDialog(
    info: UpdateInfo,
    onDismiss: () -> Unit
) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    var isDownloading by remember { mutableStateOf(false) }
    var downloadProgress by remember { mutableIntStateOf(0) }
    var downloadedApk by remember { mutableStateOf<File?>(null) }
    var statusText by remember { mutableStateOf<String?>(null) }
    var statusIsError by remember { mutableStateOf(false) }

    val sizeMb = if (info.apkSizeBytes > 0L) {
        "%.1f MB".format(info.apkSizeBytes / (1024.0 * 1024.0))
    } else {
        "APK"
    }
    val canDismiss = !info.mandatory && !isDownloading
    val motionEnv = LocalSentinelMotionEnv.current
    val density = LocalDensity.current
    val enterAnim = remember { Animatable(0f) }
    val offsetPx = with(density) { SentinelMotion.POPOVER_OFFSET_DP.toPx() }

    LaunchedEffect(Unit) {
        val dur = if (motionEnv.reducedMotion) {
            SentinelMotion.DURATION_REDUCED_FADE_MS
        } else {
            SentinelMotion.DURATION_POPOVER_ENTER_MS
        }
        enterAnim.animateTo(
            targetValue = 1f,
            animationSpec = tween(durationMillis = dur, easing = SentinelMotion.VelvetEnterEasing)
        )
    }

    Dialog(
        onDismissRequest = { if (canDismiss) onDismiss() },
        properties = DialogProperties(
            dismissOnBackPress = canDismiss,
            dismissOnClickOutside = canDismiss
        )
    ) {
        LiquidGlassCard(
            modifier = Modifier
                .fillMaxWidth()
                .graphicsLayer {
                    val p = enterAnim.value
                    alpha = p
                    if (!motionEnv.reducedMotion) {
                        val s = SentinelMotion.POPOVER_INITIAL_SCALE +
                            (1f - SentinelMotion.POPOVER_INITIAL_SCALE) * p
                        scaleX = s
                        scaleY = s
                        translationY = (1f - p) * offsetPx
                    }
                },
            accentTint = SentinelColors.SignalEmerald,
            strongRim = true,
            shape = RoundedCornerShape(26.dp),
            contentPadding = PaddingValues(18.dp),
            verticalArrangement = Arrangement.spacedBy(10.dp)
        ) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    Icon(
                        imageVector = Icons.Rounded.SystemUpdate,
                        contentDescription = null,
                        tint = SentinelColors.SignalEmerald,
                        modifier = Modifier.size(22.dp)
                    )
                    Text(
                        text = if (info.mandatory) "Yêu cầu cập nhật" else "Có bản cập nhật mới",
                        style = MaterialTheme.typography.titleMedium,
                        fontWeight = FontWeight.Bold,
                        color = SentinelColors.TextPrimary
                    )
                }
                LiquidGlassPill(
                    text = "v${info.latestVersion}",
                    color = if (info.mandatory) SentinelColors.SignalAmber else SentinelColors.SignalEmerald
                )
            }

            Text(
                text = "Hiện tại: v${info.currentVersion} -> Mới nhất: v${info.latestVersion} ($sizeMb)",
                style = MaterialTheme.typography.labelMedium,
                fontFamily = FontFamily.Monospace,
                color = SentinelColors.SignalEmerald
            )

            Text(
                text = if (info.releaseNotes.isNotBlank()) {
                    info.releaseNotes
                } else {
                    "Đã có phiên bản mới nhất của SentinelDroid. Vui lòng cập nhật để nhận các bản vá bảo mật và tính năng mới."
                },
                style = MaterialTheme.typography.bodyMedium,
                color = SentinelColors.TextSecondary,
                maxLines = 8,
                overflow = TextOverflow.Ellipsis
            )

            if (isDownloading) {
                LinearProgressIndicator(
                    progress = { downloadProgress / 100f },
                    modifier = Modifier.fillMaxWidth(),
                    color = SentinelColors.SignalEmerald,
                    trackColor = SentinelColors.GlassRimSoft
                )
                Text(
                    text = "Đang tải & xác thực SHA-256: $downloadProgress%",
                    style = MaterialTheme.typography.labelMedium,
                    fontFamily = FontFamily.Monospace,
                    color = SentinelColors.TextSecondary
                )
            }

            if (statusText != null) {
                Text(
                    text = statusText!!,
                    style = MaterialTheme.typography.labelMedium,
                    color = if (statusIsError) SentinelColors.SignalRed else SentinelColors.SignalEmerald
                )
            }

            val readyApk = downloadedApk
            LiquidGlassButton(
                onClick = {
                    if (readyApk != null && readyApk.exists()) {
                        val opened = AppUpdater.launchInstaller(context, readyApk)
                        if (!opened) {
                            statusText = "Hãy bật 'Cho phép từ nguồn này' rồi quay lại bấm 'Cài đặt v${info.latestVersion}'."
                            statusIsError = false
                        }
                    } else {
                        isDownloading = true
                        downloadProgress = 0
                        statusText = null
                        statusIsError = false
                        scope.launch {
                            val res = withContext(Dispatchers.IO) {
                                AppUpdater.downloadAndVerifyApk(context, info) { pct ->
                                    scope.launch(Dispatchers.Main) { downloadProgress = pct }
                                }
                            }
                            isDownloading = false
                            res.onSuccess { file ->
                                downloadedApk = file
                                val opened = AppUpdater.launchInstaller(context, file)
                                statusText = if (opened) {
                                    "Đã xác thực SHA-256. Đang mở trình cài đặt..."
                                } else {
                                    "Đã tải xong! Cấp quyền cài ứng dụng rồi quay lại bấm 'Cài đặt v${info.latestVersion}'."
                                }
                                statusIsError = false
                            }.onFailure { err ->
                                statusText = err.message ?: "Tải bản cập nhật thất bại. Thử lại hoặc tải qua trình duyệt."
                                statusIsError = true
                            }
                        }
                    }
                },
                enabled = !isDownloading,
                modifier = Modifier.fillMaxWidth()
            ) {
                Icon(Icons.Rounded.CloudDownload, contentDescription = null, modifier = Modifier.size(18.dp))
                Spacer(Modifier.width(7.dp))
                Text(
                    text = if (readyApk != null && readyApk.exists()) "Cài đặt v${info.latestVersion}" else "Cập nhật ngay",
                    fontWeight = FontWeight.Bold
                )
            }

            LiquidGlassTonalButton(
                onClick = {
                    try {
                        val targetUrl = info.apkUrl ?: info.releasePageUrl
                        val intent = Intent(Intent.ACTION_VIEW, Uri.parse(targetUrl)).apply {
                            addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
                        }
                        context.startActivity(intent)
                    } catch (_: Exception) {
                        Toast.makeText(context, "Không mở được trình duyệt", Toast.LENGTH_SHORT).show()
                    }
                },
                enabled = !isDownloading,
                accent = SentinelColors.SignalCyan,
                modifier = Modifier.fillMaxWidth()
            ) {
                Icon(Icons.Rounded.OpenInBrowser, contentDescription = null, tint = SentinelColors.SignalCyan, modifier = Modifier.size(16.dp))
                Spacer(Modifier.width(6.dp))
                Text("Tải trực tiếp qua trình duyệt", style = MaterialTheme.typography.labelMedium, color = SentinelColors.TextPrimary)
            }

            if (!info.mandatory) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.End
                ) {
                    TextButton(onClick = onDismiss, enabled = !isDownloading) {
                        Text("Để sau", color = SentinelColors.TextSecondary)
                    }
                }
            }
        }
    }
}
