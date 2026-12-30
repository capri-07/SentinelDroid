package com.sentineldroid.security.vpn

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.net.VpnService
import androidx.core.content.ContextCompat
import com.sentineldroid.security.data.SentinelPrefs

/**
 * Re-schedules 24h background threat feeds and optionally re-arms the local DNS/DoH
 * VPN firewall automatically after device reboot when permission is already granted.
 */
class SentinelBootReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent?) {
        val action = intent?.action ?: return
        if (action != Intent.ACTION_BOOT_COMPLETED && action != Intent.ACTION_MY_PACKAGE_REPLACED) {
            return
        }
        val prefs = SentinelPrefs(context)
        if (prefs.autoUpdateFeeds) {
            FeedUpdateScheduler.schedule(context, prefs.autoUpdateWifiOnly)
        }
        if (prefs.autoStartOnBoot && VpnService.prepare(context) == null) {
            try {
                val vpnIntent = Intent(context, SentinelVpnService::class.java).apply {
                    this.action = SentinelVpnService.ACTION_START
                }
                ContextCompat.startForegroundService(context, vpnIntent)
            } catch (_: Exception) {
            }
        }
    }
}
