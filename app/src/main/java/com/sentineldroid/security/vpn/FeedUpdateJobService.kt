package com.sentineldroid.security.vpn

import android.Manifest
import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.job.JobParameters
import android.app.job.JobService
import android.content.Intent
import android.content.pm.PackageManager
import android.os.Build
import androidx.core.content.ContextCompat
import com.sentineldroid.security.BuildConfig
import com.sentineldroid.security.MainActivity
import com.sentineldroid.security.R
import com.sentineldroid.security.data.SentinelPrefs
import com.sentineldroid.security.scanner.RemoteIocUpdater
import com.sentineldroid.security.scanner.SignatureDbManager
import com.sentineldroid.security.updater.AppUpdater
import com.sentineldroid.security.updater.UpdateInfo
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.async
import kotlinx.coroutines.cancel
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.launch
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

class FeedUpdateJobService : JobService() {
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private var runningJob: Job? = null

    override fun onStartJob(params: JobParameters?): Boolean {
        val prefs = SentinelPrefs(applicationContext)
        if (!prefs.autoUpdateFeeds) {
            return false
        }

        runningJob?.cancel()
        runningJob = scope.launch {
            try {
                val previousCount = prefs.feedDomainCount
                val (blocklistPair, scannerPair) = coroutineScope {
                    val domainsJob = async { BlocklistUpdater.downloadAndInstall(applicationContext) }
                    val adJob = async { BlocklistUpdater.downloadAndInstallAdBlock(applicationContext, strictMode = prefs.strictAdBlock) }
                    val iocJob = async { RemoteIocUpdater.downloadAndInstall(applicationContext, prefs.iocRulesUrl) }
                    val bloomJob = async { SignatureDbManager.downloadBloomDb(applicationContext) }
                    Pair(
                        Pair(domainsJob.await(), adJob.await()),
                        Pair(iocJob.await(), bloomJob.await())
                    )
                }
                val (threatRes, adRes) = blocklistPair
                val (iocRes, bloomRes) = scannerPair

                val appUpdateRes = AppUpdater.checkLatest(BuildConfig.VERSION_NAME)
                appUpdateRes.onSuccess { info ->
                    if (info.isUpdateAvailable) {
                        AppUpdater.savePendingUpdate(applicationContext, info)
                        postAppUpdateNotification(info)
                    } else {
                        AppUpdater.clearPendingUpdate(applicationContext)
                    }
                }

                val stamp = SimpleDateFormat("dd/MM HH:mm", Locale.US).format(Date())
                if (iocRes.success) {
                    prefs.iocRuleCount = iocRes.ruleCount
                    prefs.iocRulesUpdated = "$stamp (v${iocRes.version})"
                }
                if (adRes.success) {
                    prefs.adBlockDomainCount = adRes.domainCount
                    prefs.adBlockLastUpdated = stamp
                }
                if (threatRes.success) {
                    val delta = threatRes.domainCount - previousCount
                    prefs.feedDomainCount = threatRes.domainCount
                    prefs.feedLastUpdated = stamp
                    prefs.lastFeedDelta = delta
                    postUpdateNotification(threatRes.domainCount, delta, bloomRes.first)
                    jobFinished(params, false)
                } else if (adRes.success || iocRes.success || bloomRes.first) {
                    jobFinished(params, false)
                } else {
                    // Ask JobScheduler to retry with backoff if all network updates failed
                    jobFinished(params, true)
                }
            } catch (e: CancellationException) {
                throw e
            } catch (_: Exception) {
                jobFinished(params, true)
            }
        }
        return true
    }

    override fun onStopJob(params: JobParameters?): Boolean {
        runningJob?.cancel()
        runningJob = null
        return true
    }

    override fun onDestroy() {
        scope.cancel()
        super.onDestroy()
    }

    private fun postUpdateNotification(totalDomains: Int, delta: Int, bloomUpdated: Boolean) {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            val granted = ContextCompat.checkSelfPermission(
                this,
                Manifest.permission.POST_NOTIFICATIONS
            ) == PackageManager.PERMISSION_GRANTED
            if (!granted) return
        }

        val manager = getSystemService(NotificationManager::class.java) ?: return
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val channel = NotificationChannel(
                CHANNEL_ID,
                "Cập nhật Threat Feed",
                NotificationManager.IMPORTANCE_DEFAULT
            ).apply {
                description = "Thông báo khi blocklist mã độc được tự động cập nhật"
            }
            manager.createNotificationChannel(channel)
        }

        val deltaText = when {
            delta > 0 -> "+$delta domain mới"
            delta < 0 -> "${delta} domain hết hạn"
            else -> "Không có thay đổi mới"
        }
        val bloomSuffix = if (bloomUpdated) " • Bloom DB OK" else ""

        val openIntent = PendingIntent.getActivity(
            this,
            2,
            Intent(this, MainActivity::class.java),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        )

        val builder = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            Notification.Builder(this, CHANNEL_ID)
        } else {
            @Suppress("DEPRECATION")
            Notification.Builder(this)
        }

        val notification = builder
            .setContentTitle("Threat Feed đã cập nhật")
            .setContentText("$deltaText • Tổng $totalDomains domain$bloomSuffix")
            .setSmallIcon(R.drawable.ic_sentinel_shield)
            .setContentIntent(openIntent)
            .setAutoCancel(true)
            .build()

        manager.notify(NOTIFICATION_ID, notification)
    }

    private fun postAppUpdateNotification(info: UpdateInfo) {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            val granted = ContextCompat.checkSelfPermission(
                this,
                Manifest.permission.POST_NOTIFICATIONS
            ) == PackageManager.PERMISSION_GRANTED
            if (!granted) return
        }

        val manager = getSystemService(NotificationManager::class.java) ?: return
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val channel = NotificationChannel(
                UPDATE_CHANNEL_ID,
                "Cập nhật ứng dụng SentinelDroid",
                NotificationManager.IMPORTANCE_HIGH
            ).apply {
                description = "Thông báo ngay khi có bản cập nhật ứng dụng mới"
            }
            manager.createNotificationChannel(channel)
        }

        val openIntent = PendingIntent.getActivity(
            this,
            3,
            Intent(this, MainActivity::class.java).apply {
                addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TOP)
            },
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        )

        val builder = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            Notification.Builder(this, UPDATE_CHANNEL_ID)
        } else {
            @Suppress("DEPRECATION")
            Notification.Builder(this)
        }

        val notification = builder
            .setContentTitle("Yêu cầu cập nhật SentinelDroid v${info.latestVersion}")
            .setContentText("Chạm để tải và cài đặt bản v${info.latestVersion} (xác thực SHA-256).")
            .setSmallIcon(R.drawable.ic_sentinel_shield)
            .setContentIntent(openIntent)
            .setAutoCancel(true)
            .build()

        manager.notify(UPDATE_NOTIFICATION_ID, notification)
    }

    companion object {
        private const val CHANNEL_ID = "sentinel_feed_updates"
        private const val NOTIFICATION_ID = 1002
        private const val UPDATE_CHANNEL_ID = "sentinel_app_updates"
        private const val UPDATE_NOTIFICATION_ID = 1003
    }
}
