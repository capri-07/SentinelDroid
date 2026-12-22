package com.sentineldroid.security.vpn

import android.app.job.JobInfo
import android.app.job.JobScheduler
import android.content.ComponentName
import android.content.Context
import android.os.Build

/**
 * Schedules periodic 24-hour background threat feed updates using Android's native JobScheduler.
 * Zero external Gradle dependencies (no WorkManager dependency required).
 */
object FeedUpdateScheduler {
    const val JOB_ID = 2042
    private const val INTERVAL_MS = 24L * 60L * 60L * 1000L // 24 hours
    private const val FLEX_MS = 60L * 60L * 1000L // 1 hour flex window

    fun schedule(context: Context, wifiOnly: Boolean): Boolean {
        val scheduler = context.getSystemService(Context.JOB_SCHEDULER_SERVICE) as? JobScheduler
            ?: return false
        val component = ComponentName(context, FeedUpdateJobService::class.java)
        val networkType = if (wifiOnly) {
            JobInfo.NETWORK_TYPE_UNMETERED
        } else {
            JobInfo.NETWORK_TYPE_ANY
        }

        val builder = JobInfo.Builder(JOB_ID, component)
            .setRequiredNetworkType(networkType)
            .setPersisted(true)

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.N) {
            builder.setPeriodic(INTERVAL_MS, FLEX_MS)
        } else {
            builder.setPeriodic(INTERVAL_MS)
        }

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            builder.setRequiresBatteryNotLow(true)
        }

        return try {
            scheduler.schedule(builder.build()) == JobScheduler.RESULT_SUCCESS
        } catch (_: Exception) {
            // Fallback without persistence on strict OEM ROMs if BOOT_COMPLETED restriction hits
            try {
                builder.setPersisted(false)
                scheduler.schedule(builder.build()) == JobScheduler.RESULT_SUCCESS
            } catch (_: Exception) {
                false
            }
        }
    }

    fun cancel(context: Context) {
        val scheduler = context.getSystemService(Context.JOB_SCHEDULER_SERVICE) as? JobScheduler
            ?: return
        scheduler.cancel(JOB_ID)
    }

    fun isScheduled(context: Context): Boolean {
        val scheduler = context.getSystemService(Context.JOB_SCHEDULER_SERVICE) as? JobScheduler
            ?: return false
        return scheduler.allPendingJobs.any { it.id == JOB_ID }
    }
}
