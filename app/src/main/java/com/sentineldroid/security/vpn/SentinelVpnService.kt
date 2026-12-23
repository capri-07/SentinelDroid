package com.sentineldroid.security.vpn

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Intent
import android.content.SharedPreferences
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import com.sentineldroid.security.MainActivity
import com.sentineldroid.security.R
import com.sentineldroid.security.data.SentinelPrefs
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Semaphore
import java.io.FileInputStream
import java.io.FileOutputStream
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress

class SentinelVpnService : VpnService() {
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private val upstreamLimiter = Semaphore(MAX_CONCURRENT_LOOKUPS)
    private var vpnInterface: ParcelFileDescriptor? = null
    private var loopJob: Job? = null
    private lateinit var prefs: SentinelPrefs
    private lateinit var rawPrefs: SharedPreferences

    @Volatile
    private var cachedCustomBlocked: Set<String> = emptySet()

    @Volatile
    private var cachedAdBlockEnabled: Boolean = true

    private val prefListener = SharedPreferences.OnSharedPreferenceChangeListener { _, key ->
        if (key == null || key == SentinelPrefs.KEY_CUSTOM_BLOCKS) {
            cachedCustomBlocked = prefs.getCustomBlockedDomains()
        }
        if (key == null || key == SentinelPrefs.KEY_ADBLOCK_ENABLED) {
            cachedAdBlockEnabled = prefs.adBlockEnabled
            DnsCache.clear()
        }
        if (key == "upstream_dns" || key == "doh_enabled") {
            DoHResolver.resetBreaker()
        }
    }

    override fun onCreate() {
        super.onCreate()
        prefs = SentinelPrefs(this)
        rawPrefs = getSharedPreferences("sentinel_prefs", MODE_PRIVATE)
        cachedCustomBlocked = prefs.getCustomBlockedDomains()
        cachedAdBlockEnabled = prefs.adBlockEnabled
        rawPrefs.registerOnSharedPreferenceChangeListener(prefListener)
        createNotificationChannel()
        // Ensure cached live threat & adblock feeds are loaded even if service starts standalone
        scope.launch {
            if (ThreatBlocklist.externalDomainCount() == 0) {
                BlocklistUpdater.loadCachedDomains(applicationContext)
            }
            if (ThreatBlocklist.externalAdDomainCount() == 0) {
                BlocklistUpdater.loadCachedAdDomains(applicationContext)
            }
        }
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_STOP -> {
                stopVpn()
                stopSelf()
                return START_NOT_STICKY
            }
            else -> {
                val adSuffix = if (prefs.adBlockEnabled) " + AdBlock" else ""
                val modeText = if (prefs.dohEnabled) {
                    "Đang bảo vệ DNS (DoH$adSuffix)"
                } else {
                    "Đang bảo vệ DNS (UDP$adSuffix)"
                }
                startForeground(NOTIFICATION_ID, buildNotification(modeText))
                startVpn()
                return START_STICKY
            }
        }
    }

    private fun startVpn() {
        if (loopJob?.isActive == true) return
        val upstreamDns = prefs.upstreamDns

        val builder = Builder()
            .setSession("SentinelDroid Firewall")
            .setMtu(1500)
            .addAddress(VPN_ADDRESS, 32)
            .addDnsServer(VPN_DNS_SERVER)
            .addRoute(VPN_DNS_SERVER, 32)

        try {
            builder.addDisallowedApplication(packageName)
        } catch (_: Exception) {
        }

        vpnInterface = builder.establish()
        if (vpnInterface == null) {
            FirewallState.setRunning(false, upstreamDns)
            stopSelf()
            return
        }

        FirewallState.setRunning(true, upstreamDns)

        val pfd = vpnInterface ?: return
        loopJob = scope.launch {
            val input = FileInputStream(pfd.fileDescriptor)
            val output = FileOutputStream(pfd.fileDescriptor)
            val buffer = ByteArray(32767)
            val writeLock = Any()

            try {
                while (isActive) {
                    val length = input.read(buffer)
                    if (length <= 0) continue

                    val parsed = PacketUtils.parseIpv4UdpDns(buffer, length) ?: continue
                    val match = ThreatBlocklist.check(
                        domain = parsed.domain,
                        customBlocked = cachedCustomBlocked,
                        adBlockEnabled = cachedAdBlockEnabled
                    )

                    if (match.blocked) {
                        FirewallState.recordQuery(
                            domain = parsed.domain,
                            blocked = true,
                            reason = match.reason,
                            category = match.category
                        )
                        val nxResp = PacketUtils.buildNxDomainResponse(parsed.dnsPayload)
                        val replyPacket = PacketUtils.buildIpv4UdpPacket(parsed, nxResp)
                        synchronized(writeLock) {
                            output.write(replyPacket)
                            output.flush()
                        }
                    } else {
                        val currentUpstream = prefs.upstreamDns
                        val useDoh = prefs.dohEnabled
                        val upstreamId = if (useDoh) "doh:$currentUpstream" else "udp:$currentUpstream"
                        val cacheKey = DnsCache.buildKey(parsed.domain, parsed.dnsPayload, upstreamId)
                        val cachedResponse = DnsCache.get(cacheKey, parsed.dnsPayload)
                        if (cachedResponse != null) {
                            FirewallState.recordQuery(
                                domain = parsed.domain,
                                blocked = false,
                                reason = "${match.reason} [CACHE]"
                            )
                            val replyPacket = PacketUtils.buildIpv4UdpPacket(parsed, cachedResponse)
                            synchronized(writeLock) {
                                output.write(replyPacket)
                                output.flush()
                            }
                            continue
                        }

                        // Bound in-flight upstream lookups so DNS bursts cannot exhaust threads/battery
                        if (!upstreamLimiter.tryAcquire()) {
                            FirewallState.recordQuery(
                                domain = parsed.domain,
                                blocked = false,
                                reason = "${match.reason} [THROTTLED]"
                            )
                            continue
                        }

                        val dohEndpoint = SentinelPrefs.dohEndpointFor(currentUpstream)
                        launch(Dispatchers.IO) {
                            try {
                                var response: ByteArray?
                                var protocolLabel = "UDP"

                                if (useDoh) {
                                    response = DoHResolver.resolve(parsed.dnsPayload, dohEndpoint)
                                    if (response != null) {
                                        protocolLabel = "DoH"
                                    } else {
                                        response = forwardDnsQuery(parsed.dnsPayload, currentUpstream)
                                        protocolLabel = if (DoHResolver.isCircuitOpen()) {
                                            "UDP (breaker)"
                                        } else {
                                            "UDP fallback"
                                        }
                                    }
                                } else {
                                    response = forwardDnsQuery(parsed.dnsPayload, currentUpstream)
                                }

                                if (response != null) {
                                    DnsCache.put(cacheKey, response)
                                }

                                FirewallState.recordQuery(
                                    domain = parsed.domain,
                                    blocked = false,
                                    reason = "${match.reason} [$protocolLabel]"
                                )

                                if (response != null) {
                                    val replyPacket = PacketUtils.buildIpv4UdpPacket(parsed, response)
                                    try {
                                        synchronized(writeLock) {
                                            output.write(replyPacket)
                                            output.flush()
                                        }
                                    } catch (_: Exception) {
                                    }
                                }
                            } finally {
                                upstreamLimiter.release()
                            }
                        }
                    }
                }
            } catch (e: CancellationException) {
                throw e
            } catch (_: Exception) {
                // Normal shutdown when TUN fd closes
            } finally {
                FirewallState.setRunning(false, prefs.upstreamDns)
            }
        }
    }

    private fun forwardDnsQuery(query: ByteArray, upstreamIp: String): ByteArray? {
        var socket: DatagramSocket? = null
        return try {
            socket = DatagramSocket()
            protect(socket)
            socket.soTimeout = 3000
            val address = InetAddress.getByName(upstreamIp)
            val outPacket = DatagramPacket(query, query.size, address, 53)
            socket.send(outPacket)

            val respBuf = ByteArray(4096)
            val inPacket = DatagramPacket(respBuf, respBuf.size)
            socket.receive(inPacket)
            respBuf.copyOf(inPacket.length)
        } catch (_: Exception) {
            null
        } finally {
            socket?.close()
        }
    }

    private fun stopVpn() {
        loopJob?.cancel()
        loopJob = null
        try {
            vpnInterface?.close()
        } catch (_: Exception) {
        }
        vpnInterface = null
        DnsCache.clear()
        FirewallState.setRunning(false, prefs.upstreamDns)
    }

    override fun onDestroy() {
        try {
            rawPrefs.unregisterOnSharedPreferenceChangeListener(prefListener)
        } catch (_: Exception) {
        }
        stopVpn()
        scope.cancel()
        super.onDestroy()
    }

    private fun createNotificationChannel() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val channel = NotificationChannel(
                CHANNEL_ID,
                getString(R.string.vpn_channel_name),
                NotificationManager.IMPORTANCE_LOW
            )
            channel.description = "Hiển thị trạng thái lọc DNS cục bộ"
            val manager = getSystemService(NotificationManager::class.java)
            manager?.createNotificationChannel(channel)
        }
    }

    private fun buildNotification(text: String): Notification {
        val openIntent = PendingIntent.getActivity(
            this,
            0,
            Intent(this, MainActivity::class.java),
            PendingIntent.FLAG_IMMUTABLE
        )
        val stopIntent = PendingIntent.getService(
            this,
            1,
            Intent(this, SentinelVpnService::class.java).apply { action = ACTION_STOP },
            PendingIntent.FLAG_IMMUTABLE
        )
        val builder = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            Notification.Builder(this, CHANNEL_ID)
        } else {
            @Suppress("DEPRECATION")
            Notification.Builder(this)
        }
        return builder
            .setContentTitle("SentinelDroid Firewall")
            .setContentText(text)
            .setSmallIcon(R.drawable.ic_sentinel_shield)
            .setContentIntent(openIntent)
            .setOngoing(true)
            .addAction(
                Notification.Action.Builder(null, "Dừng", stopIntent).build()
            )
            .build()
    }

    companion object {
        const val ACTION_START = "com.sentineldroid.security.VPN_START"
        const val ACTION_STOP = "com.sentineldroid.security.VPN_STOP"
        private const val CHANNEL_ID = "sentinel_vpn_channel"
        private const val NOTIFICATION_ID = 1001
        private const val MAX_CONCURRENT_LOOKUPS = 24
        private const val VPN_ADDRESS = "10.215.173.1"
        private const val VPN_DNS_SERVER = "10.215.173.2"
    }
}
