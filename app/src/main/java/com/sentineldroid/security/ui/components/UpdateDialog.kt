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
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Icon
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.window.Dialog
import com.sentineldroid.security.BuildConfig
import com.sentineldroid.security.ui.theme.LiquidGlassButton
import com.sentineldroid.security.ui.theme.LiquidGlassCard
import com.sentineldroid.security.ui.theme.LiquidGlassPill
import com.sentineldroid.security.ui.theme.LiquidGlassTonalButton
import com.sentineldroid.security.ui.theme.SentinelColors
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
                "CẬP NHẬT ỨNG DỤNG (GITHUB)",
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
                            statusText = "Có bản mới v${info.latestVersion}!"
                            statusIsError = false
                        } else if (info.apkUrl == null) {
                            statusText = "Bản v${info.latestVersion} chưa đính kèm file APK."
                            statusIsError = true
                        } else {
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
                Text("Đang kiểm tra GitHub Releases...", color = SentinelColors.TextPrimary)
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
                        "Đang tải & kiểm tra SHA-256: $downloadProgress%",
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
                        color = SentinelColors.OnSignalEmerald,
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

@Composable
fun AppUpdateDialog(
    info: UpdateInfo,
    onDismiss: () -> Unit,
    onSkipVersion: () -> Unit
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

    Dialog(onDismissRequest = { if (!isDownloading) onDismiss() }) {
        LiquidGlassCard(
            modifier = Modifier.fillMaxWidth(),
            accentTint = SentinelColors.SignalEmerald,
            strongRim = true,
            shape = RoundedCornerShape(28.dp),
            contentPadding = PaddingValues(SentinelSpacing.lg),
            verticalArrangement = Arrangement.spacedBy(SentinelSpacing.sm)
        ) {
            Row(
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                Icon(
                    imageVector = Icons.Rounded.CloudDownload,
                    contentDescription = null,
                    tint = SentinelColors.SignalEmerald
                )
                Text(
                    text = "Có bản mới v${info.latestVersion}",
                    style = MaterialTheme.typography.titleMedium,
                    fontWeight = FontWeight.Bold,
                    color = SentinelColors.TextPrimary
                )
            }

            Text(
                text = "Hiện tại: v${info.currentVersion} -> Mới: v${info.latestVersion} ($sizeMb)",
                style = MaterialTheme.typography.labelMedium,
                fontFamily = FontFamily.Monospace,
                color = SentinelColors.SignalEmerald
            )

            Text(
                text = if (info.releaseNotes.isNotBlank()) {
                    info.releaseNotes
                } else {
                    "Bấm 'Cập nhật ngay' để tải ngầm, kiểm tra SHA-256 và cài đè trực tiếp."
                },
                style = MaterialTheme.typography.bodyMedium,
                color = SentinelColors.TextSecondary,
                maxLines = 6,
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
                            statusText = "Cấp quyền 'Cài đặt ứng dụng không rõ nguồn gốc' rồi bấm lại."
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
                    text = if (readyApk != null && readyApk.exists()) "Cài đặt v${info.latestVersion}" else "Cập nhật ngay",
                    color = SentinelColors.OnSignalEmerald,
                    fontWeight = FontWeight.SemiBold
                )
            }

            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.End
            ) {
                TextButton(onClick = onSkipVersion, enabled = !isDownloading) {
                    Text("Bỏ qua bản này", color = SentinelColors.TextSecondary)
                }
                TextButton(onClick = onDismiss, enabled = !isDownloading) {
                    Text("Để sau", color = SentinelColors.TextPrimary)
                }
            }
        }
    }
}
