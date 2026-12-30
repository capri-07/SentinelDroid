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
import java.util.concurrent.atomic.AtomicLong

class SentinelVpnService : VpnService() {
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private val upstreamLimiter = Semaphore(MAX_CONCURRENT_LOOKUPS)
    private var vpnInterface: ParcelFileDescriptor? = null
    private var loopJob: Job? = null
    private lateinit var prefs: SentinelPrefs
    private lateinit var rawPrefs: SharedPreferences
    private val lastNotifUpdateMs = AtomicLong(0L)

    @Volatile
    private var cachedCustomBlocked: Set<String> = emptySet()

    @Volatile
    private var cachedCustomAllowed: Set<String> = emptySet()

    @Volatile
    private var cachedAdBlockEnabled: Boolean = true

    @Volatile
    private var cachedStrictAdBlock: Boolean = false

    @Volatile
    private var cachedZeroIpResponse: Boolean = true

    @Volatile
    private var cachedCnameUnmasking: Boolean = true

    @Volatile
    private var cachedRebindProtection: Boolean = true

    private val prefListener = SharedPreferences.OnSharedPreferenceChangeListener { _, key ->
        when (key) {
            null -> {
                reloadCachedPrefs()
                DnsCache.clear()
                DoHResolver.resetBreaker()
            }
            SentinelPrefs.KEY_CUSTOM_BLOCKS,
            SentinelPrefs.KEY_CUSTOM_ALLOWS -> {
                cachedCustomBlocked = prefs.getCustomBlockedDomains()
                cachedCustomAllowed = prefs.getCustomAllowedDomains()
                DnsCache.clear()
            }
            SentinelPrefs.KEY_ADBLOCK_ENABLED,
            SentinelPrefs.KEY_STRICT_ADBLOCK,
            SentinelPrefs.KEY_ZERO_IP_RESPONSE,
            SentinelPrefs.KEY_CNAME_UNMASKING,
            SentinelPrefs.KEY_DNS_REBIND_PROTECTION -> {
                reloadCachedPrefs()
                DnsCache.clear()
                refreshForegroundNotification(force = true)
            }
            SentinelPrefs.KEY_UPSTREAM_DNS,
            SentinelPrefs.KEY_CUSTOM_DOH_URL,
            SentinelPrefs.KEY_DOH_ENABLED -> {
                DoHResolver.resetBreaker()
                DnsCache.clear()
                FirewallState.setRunning(
                    running = FirewallState.state.value.isRunning,
                    upstreamDns = prefs.upstreamDns,
                    ipv6Active = prefs.ipv6VpnEnabled
                )
                refreshForegroundNotification(force = true)
            }
        }
    }

    private fun reloadCachedPrefs() {
        cachedCustomBlocked = prefs.getCustomBlockedDomains()
        cachedCustomAllowed = prefs.getCustomAllowedDomains()
        cachedAdBlockEnabled = prefs.adBlockEnabled
        cachedStrictAdBlock = prefs.strictAdBlock
        cachedZeroIpResponse = prefs.zeroIpBlockResponse
        cachedCnameUnmasking = prefs.cnameUnmasking
        cachedRebindProtection = prefs.dnsRebindProtection
    }

    override fun onCreate() {
        super.onCreate()
        prefs = SentinelPrefs(this)
        rawPrefs = getSharedPreferences("sentinel_prefs", MODE_PRIVATE)
        reloadCachedPrefs()
        rawPrefs.registerOnSharedPreferenceChangeListener(prefListener)
        createNotificationChannel()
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
            ACTION_RELOAD -> {
                startForeground(NOTIFICATION_ID, buildNotification(buildStatusSummary()))
                stopVpn()
                startVpn()
                return START_STICKY
            }
            else -> {
                startForeground(NOTIFICATION_ID, buildNotification(buildStatusSummary()))
                startVpn()
                return START_STICKY
            }
        }
    }

    private fun buildStatusSummary(): String {
        val proto = if (prefs.dohEnabled) "DoH" else "UDP"
        val adSuffix = if (prefs.adBlockEnabled) " + AdBlock" else ""
        val v6Suffix = if (prefs.ipv6VpnEnabled) " • IPv4/v6" else ""
        val st = FirewallState.state.value
        val counts = if (st.totalQueries > 0L) " • Chặn ${st.blockedQueries}/${st.totalQueries}" else ""
        return "Bảo vệ DNS ($proto$adSuffix$v6Suffix)$counts"
    }

    private fun refreshForegroundNotification(force: Boolean = false) {
        if (!FirewallState.state.value.isRunning) return
        val now = System.currentTimeMillis()
        val prev = lastNotifUpdateMs.get()
        if (!force && now - prev < 12_000L) return
        if (force || lastNotifUpdateMs.compareAndSet(prev, now)) {
            if (force) lastNotifUpdateMs.set(now)
            val manager = getSystemService(NotificationManager::class.java)
            manager?.notify(NOTIFICATION_ID, buildNotification(buildStatusSummary()))
        }
    }

    private fun startVpn() {
        if (loopJob?.isActive == true) return
        val upstreamDns = prefs.upstreamDns
        val useIpv6 = prefs.ipv6VpnEnabled

        val builder = Builder()
            .setSession("SentinelDroid Firewall v11")
            .setMtu(1500)
            .addAddress(VPN_ADDRESS, 32)
            .addDnsServer(VPN_DNS_SERVER)
            .addRoute(VPN_DNS_SERVER, 32)

        if (useIpv6) {
            try {
                builder
                    .addAddress(VPN_IPV6_ADDRESS, 128)
                    .addDnsServer(VPN_IPV6_DNS_SERVER)
                    .addRoute(VPN_IPV6_DNS_SERVER, 128)
            } catch (_: Exception) {
            }
        }

        // Always exclude SentinelDroid itself so DoH/UDP upstream & feed downloads never loop
        try {
            builder.addDisallowedApplication(packageName)
        } catch (_: Exception) {
        }

        // Per-app split-tunneling bypasses configured by the user
        for (bypassPkg in prefs.getVpnBypassPackages()) {
            if (bypassPkg != packageName) {
                try {
                    builder.addDisallowedApplication(bypassPkg)
                } catch (_: Exception) {
                }
            }
        }

        vpnInterface = builder.establish()
        if (vpnInterface == null) {
            FirewallState.setRunning(false, upstreamDns, useIpv6)
            stopSelf()
            return
        }

        FirewallState.setRunning(true, upstreamDns, useIpv6)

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

                    val parsed = PacketUtils.parseDnsPacket(buffer, length) ?: continue
                    val qLabel = PacketUtils.qtypeLabel(parsed.qtype)
                    val match = ThreatBlocklist.check(
                        domain = parsed.domain,
                        customBlocked = cachedCustomBlocked,
                        customAllowed = cachedCustomAllowed,
                        adBlockEnabled = cachedAdBlockEnabled,
                        strictAdBlock = cachedStrictAdBlock
                    )

                    if (match.blocked) {
                        FirewallState.recordQuery(
                            domain = parsed.domain,
                            blocked = true,
                            reason = match.reason,
                            category = match.category,
                            qtype = qLabel
                        )
                        val blockedDns = buildBlockedPayload(parsed, match.category)
                        val replyPacket = PacketUtils.buildUdpReplyPacket(parsed, blockedDns)
                        synchronized(writeLock) {
                            output.write(replyPacket)
                            output.flush()
                        }
                        refreshForegroundNotification(force = false)
                    } else {
                        val currentUpstream = prefs.upstreamDns
                        val useDoh = prefs.dohEnabled
                        val dohEndpoint = prefs.activeDohEndpoint()
                        val upstreamId = if (useDoh) "doh:$dohEndpoint" else "udp:$currentUpstream"
                        val cacheKey = DnsCache.buildKey(parsed.domain, parsed.dnsPayload, upstreamId)
                        val cachedResponse = DnsCache.get(cacheKey, parsed.dnsPayload)
                        if (cachedResponse != null) {
                            FirewallState.recordQuery(
                                domain = parsed.domain,
                                blocked = false,
                                reason = "${match.reason} [CACHE]",
                                qtype = qLabel
                            )
                            val replyPacket = PacketUtils.buildUdpReplyPacket(parsed, cachedResponse)
                            synchronized(writeLock) {
                                output.write(replyPacket)
                                output.flush()
                            }
                            continue
                        }

                        if (!upstreamLimiter.tryAcquire()) {
                            FirewallState.recordQuery(
                                domain = parsed.domain,
                                blocked = false,
                                reason = "${match.reason} [THROTTLED]",
                                qtype = qLabel
                            )
                            continue
                        }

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

                                if (response == null) {
                                    val stale = DnsCache.getStale(cacheKey, parsed.dnsPayload)
                                    if (stale != null) {
                                        response = stale
                                        protocolLabel = "STALE-CACHE"
                                    }
                                }

                                // Post-resolution inspection: DNS Rebinding & CNAME Cloaking
                                if (response != null) {
                                    val postBlock = inspectResolvedAnswer(parsed.domain, response)
                                    if (postBlock != null) {
                                        FirewallState.recordQuery(
                                            domain = parsed.domain,
                                            blocked = true,
                                            reason = postBlock.reason,
                                            category = postBlock.category,
                                            qtype = qLabel
                                        )
                                        val blockedPayload = buildBlockedPayload(parsed, postBlock.category)
                                        val replyPacket = PacketUtils.buildUdpReplyPacket(parsed, blockedPayload)
                                        try {
                                            synchronized(writeLock) {
                                                output.write(replyPacket)
                                                output.flush()
                                            }
                                        } catch (_: Exception) {
                                        }
                                        refreshForegroundNotification(force = false)
                                        return@launch
                                    }

                                    if (protocolLabel != "STALE-CACHE") {
                                        DnsCache.put(cacheKey, response)
                                    }
                                }

                                FirewallState.recordQuery(
                                    domain = parsed.domain,
                                    blocked = false,
                                    reason = "${match.reason} [$protocolLabel]",
                                    qtype = qLabel
                                )

                                if (response != null) {
                                    val replyPacket = PacketUtils.buildUdpReplyPacket(parsed, response)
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
            } finally {
                FirewallState.setRunning(false, prefs.upstreamDns, prefs.ipv6VpnEnabled)
            }
        }
    }

    private fun buildBlockedPayload(parsed: ParsedDnsPacket, category: BlockCategory): ByteArray {
        return if (cachedZeroIpResponse && category == BlockCategory.AD) {
            PacketUtils.buildZeroIpResponse(parsed.dnsPayload, parsed.qtype)
        } else if (cachedZeroIpResponse && (parsed.qtype == 1 || parsed.qtype == 28)) {
            PacketUtils.buildZeroIpResponse(parsed.dnsPayload, parsed.qtype)
        } else {
            PacketUtils.buildNxDomainResponse(parsed.dnsPayload)
        }
    }

    private fun inspectResolvedAnswer(queriedDomain: String, responseBytes: ByteArray): BlockMatch? {
        if (!cachedCnameUnmasking && !cachedRebindProtection) return null
        if (ThreatBlocklist.isExplicitlyAllowed(queriedDomain, cachedCustomAllowed) != null) return null

        val meta = PacketUtils.extractAnswerMetadata(responseBytes)
        if (cachedRebindProtection && meta.hasPrivateOrLoopbackIp && !ThreatBlocklist.isLocalLanDomain(queriedDomain)) {
            return BlockMatch(
                blocked = true,
                reason = "Chặn DNS Rebinding (trỏ về IP nội bộ)",
                category = BlockCategory.THREAT
            )
        }
        if (cachedCnameUnmasking && meta.cnameTargets.isNotEmpty()) {
            return ThreatBlocklist.checkCnameChain(
                cnameTargets = meta.cnameTargets,
                customBlocked = cachedCustomBlocked,
                customAllowed = cachedCustomAllowed,
                adBlockEnabled = cachedAdBlockEnabled,
                strictAdBlock = cachedStrictAdBlock
            )
        }
        return null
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
        FirewallState.setRunning(false, prefs.upstreamDns, prefs.ipv6VpnEnabled)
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
            channel.description = "Hiển thị trạng thái lọc DNS/DoH cục bộ"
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
            .setContentTitle("SentinelDroid Liquid Shield")
            .setContentText(text)
            .setSmallIcon(R.drawable.ic_sentinel_shield)
            .setContentIntent(openIntent)
            .setOnlyAlertOnce(true)
            .setOngoing(true)
            .addAction(
                Notification.Action.Builder(null, "Dừng", stopIntent).build()
            )
            .build()
    }

    companion object {
        const val ACTION_START = "com.sentineldroid.security.VPN_START"
        const val ACTION_STOP = "com.sentineldroid.security.VPN_STOP"
        const val ACTION_RELOAD = "com.sentineldroid.security.VPN_RELOAD"
        private const val CHANNEL_ID = "sentinel_vpn_channel"
        private const val NOTIFICATION_ID = 1001
        private const val MAX_CONCURRENT_LOOKUPS = 32
        private const val VPN_ADDRESS = "10.215.173.1"
        private const val VPN_DNS_SERVER = "10.215.173.2"
        private const val VPN_IPV6_ADDRESS = "fd00:53:1::1"
        private const val VPN_IPV6_DNS_SERVER = "fd00:53:1::2"
    }
}
