package com.sentineldroid.security.vpn

import android.app.PendingIntent
import android.content.Intent
import android.net.VpnService
import android.os.Build
import android.service.quicksettings.Tile
import android.service.quicksettings.TileService
import androidx.core.content.ContextCompat
import com.sentineldroid.security.MainActivity

/**
 * Android Quick Settings Tile allowing one-tap toggling of SentinelDroid Liquid Shield
 * directly from the system notification shade.
 */
class SentinelTileService : TileService() {

    override fun onStartListening() {
        super.onStartListening()
        syncTileState()
    }

    override fun onClick() {
        super.onClick()
        val isRunning = FirewallState.state.value.isRunning
        if (isRunning) {
            val stopIntent = Intent(this, SentinelVpnService::class.java).apply {
                action = SentinelVpnService.ACTION_STOP
            }
            startService(stopIntent)
            updateTile(active = false)
            return
        }

        val prepare = VpnService.prepare(this)
        if (prepare == null) {
            val startIntent = Intent(this, SentinelVpnService::class.java).apply {
                action = SentinelVpnService.ACTION_START
            }
            ContextCompat.startForegroundService(this, startIntent)
            updateTile(active = true)
        } else {
            val openApp = Intent(this, MainActivity::class.java).apply {
                addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
                putExtra(MainActivity.EXTRA_AUTO_START_VPN, true)
            }
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
                val pi = PendingIntent.getActivity(
                    this,
                    404,
                    openApp,
                    PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
                )
                startActivityAndCollapse(pi)
            } else {
                @Suppress("DEPRECATION")
                startActivityAndCollapse(openApp)
            }
        }
    }

    private fun syncTileState() {
        val state = FirewallState.state.value
        updateTile(active = state.isRunning, blocked = state.blockedQueries)
    }

    private fun updateTile(active: Boolean, blocked: Long = FirewallState.state.value.blockedQueries) {
        val tile = qsTile ?: return
        tile.state = if (active) Tile.STATE_ACTIVE else Tile.STATE_INACTIVE
        tile.label = "Liquid Shield"
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            tile.subtitle = if (active) {
                if (blocked > 0L) "Bật • Chặn $blocked" else "DoH + AdBlock"
            } else {
                "Đang tắt"
            }
        }
        tile.updateTile()
    }
}
