package com.sentineldroid.security.vpn

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.SharedPreferences
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import android.service.quicksettings.TileService
import com.sentineldroid.security.MainActivity
import com.sentineldroid.security.R
import com.sentineldroid.security.data.SentinelPrefs
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Semaphore
import java.io.FileInputStream
import java.io.FileOutputStream
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicLong

class SentinelVpnService : VpnService() {
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private val upstreamLimiter = Semaphore(MAX_CONCURRENT_LOOKUPS)
    private val inFlightLookups = ConcurrentHashMap<String, CompletableDeferred<ByteArray?>>()
    private var vpnInterface: ParcelFileDescriptor? = null
    private var loopJob: Job? = null
    private var resumeJob: Job? = null
    private var networkCallback: ConnectivityManager.NetworkCallback? = null
    private lateinit var prefs: SentinelPrefs
    private lateinit var rawPrefs: SharedPreferences
    private val lastNotifUpdateMs = AtomicLong(0L)

    // Batched lifetime counter flush to avoid frequent SharedPreferences writes on hot packet path
    private val pendingTotalBlocked = AtomicLong(0L)
    private val pendingAdsBlocked = AtomicLong(0L)
    private val pendingThreatsBlocked = AtomicLong(0L)
    private val lastLifetimeFlushMs = AtomicLong(0L)

    @Volatile
    private var filteringPauseUntilMs: Long = 0L

    @Volatile
    private var cachedCustomBlocked: Set<String> = emptySet()

    @Volatile
    private var cachedCustomAllowed: Set<String> = emptySet()

    @Volatile
    private var cachedAdBlockEnabled: Boolean = true

    @Volatile
    private var cachedTrackerEnabled: Boolean = true

    @Volatile
    private var cachedSocialTrackerEnabled: Boolean = false

    @Volatile
    private var cachedFamilySafeEnabled: Boolean = false

    @Volatile
    private var cachedStrictAdBlock: Boolean = false

    @Volatile
    private var cachedZeroIpResponse: Boolean = true

    @Volatile
    private var cachedCnameUnmasking: Boolean = true

    @Volatile
    private var cachedRebindProtection: Boolean = true

    @Volatile
    private var cachedDohStrictMode: Boolean = false

    @Volatile
    private var cachedBlockAnyQueries: Boolean = true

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
            SentinelPrefs.KEY_BLOCK_TRACKER_TELEMETRY,
            SentinelPrefs.KEY_BLOCK_SOCIAL_TRACKERS,
            SentinelPrefs.KEY_FAMILY_SAFE_SHIELD,
            SentinelPrefs.KEY_STRICT_ADBLOCK,
            SentinelPrefs.KEY_ZERO_IP_RESPONSE,
            SentinelPrefs.KEY_CNAME_UNMASKING,
            SentinelPrefs.KEY_DNS_REBIND_PROTECTION,
            SentinelPrefs.KEY_BLOCK_ANY_QUERIES -> {
                reloadCachedPrefs()
                DnsCache.clear()
                refreshForegroundNotification(force = true)
            }
            SentinelPrefs.KEY_UPSTREAM_DNS,
            SentinelPrefs.KEY_CUSTOM_DOH_URL,
            SentinelPrefs.KEY_DOH_ENABLED,
            SentinelPrefs.KEY_DOH_STRICT_MODE -> {
                reloadCachedPrefs()
                DoHResolver.resetBreaker()
                DnsCache.clear()
                FirewallState.setRunning(
                    running = FirewallState.state.value.isRunning,
                    upstreamDns = prefs.upstreamDns,
                    ipv6Active = prefs.ipv6VpnEnabled,
                    dohStrictActive = prefs.dohEnabled && prefs.dohStrictMode
                )
                refreshForegroundNotification(force = true)
            }
        }
    }

    private fun reloadCachedPrefs() {
        cachedCustomBlocked = prefs.getCustomBlockedDomains()
        cachedCustomAllowed = prefs.getCustomAllowedDomains()
        cachedAdBlockEnabled = prefs.adBlockEnabled
        cachedTrackerEnabled = prefs.blockTrackerTelemetry
        cachedSocialTrackerEnabled = prefs.blockSocialTrackers
        cachedFamilySafeEnabled = prefs.familySafeShield
        cachedStrictAdBlock = prefs.strictAdBlock
        cachedZeroIpResponse = prefs.zeroIpBlockResponse
        cachedCnameUnmasking = prefs.cnameUnmasking
        cachedRebindProtection = prefs.dnsRebindProtection
        cachedDohStrictMode = prefs.dohStrictMode
        cachedBlockAnyQueries = prefs.blockAnyQueries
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
            ACTION_PAUSE_5M -> {
                pauseAdFilteringFor5Min()
                return START_STICKY
            }
            ACTION_RESUME -> {
                resumeAdFiltering()
                return START_STICKY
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

    override fun onRevoke() {
        stopVpn()
        stopSelf()
        super.onRevoke()
    }

    private fun pauseAdFilteringFor5Min() {
        if (!FirewallState.state.value.isRunning) return
        val until = System.currentTimeMillis() + PAUSE_DURATION_MS
        filteringPauseUntilMs = until
        FirewallState.setFilteringPaused(true, until)
        DnsCache.clear()
        refreshForegroundNotification(force = true)
        resumeJob?.cancel()
        resumeJob = scope.launch {
            delay(PAUSE_DURATION_MS)
            if (filteringPauseUntilMs == until) {
                resumeAdFiltering()
            }
        }
    }

    private fun resumeAdFiltering() {
        resumeJob?.cancel()
        resumeJob = null
        filteringPauseUntilMs = 0L
        FirewallState.setFilteringPaused(false, 0L)
        DnsCache.clear()
        refreshForegroundNotification(force = true)
    }

    private fun isAdFilteringPausedNow(): Boolean {
        val until = filteringPauseUntilMs
        if (until == 0L) return false
        if (System.currentTimeMillis() >= until) {
            filteringPauseUntilMs = 0L
            FirewallState.setFilteringPaused(false, 0L)
            return false
        }
        return true
    }

    private fun buildStatusSummary(): String {
        val proto = when {
            prefs.dohEnabled && prefs.dohStrictMode -> "DoH Strict"
            prefs.dohEnabled -> "DoH TLS"
            else -> "UDP"
        }
        val adSuffix = when {
            isAdFilteringPausedNow() -> " • Tạm dừng QC"
            prefs.adBlockEnabled -> " + AdBlock"
            else -> ""
        }
        val v6Suffix = if (prefs.ipv6VpnEnabled) " • v4/v6" else ""
        val st = FirewallState.state.value
        val counts = if (st.totalQueries > 0L) " • Chặn ${st.blockedQueries}/${st.totalQueries}" else ""
        return "Liquid Shield ($proto$adSuffix$v6Suffix)$counts"
    }

    private fun refreshForegroundNotification(force: Boolean = false) {
        if (!FirewallState.state.value.isRunning) return
        val now = System.currentTimeMillis()
        val prev = lastNotifUpdateMs.get()
        if (!force && now - prev < 10_000L) return
        if (force || lastNotifUpdateMs.compareAndSet(prev, now)) {
            if (force) lastNotifUpdateMs.set(now)
            val manager = getSystemService(NotificationManager::class.java)
            manager?.notify(NOTIFICATION_ID, buildNotification(buildStatusSummary()))
        }
    }

    private fun registerNetworkObserver() {
        unregisterNetworkObserver()
        val cm = getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager ?: return
        FirewallState.setNetworkLabel(detectPhysicalNetworkLabel(cm))
        val cb = object : ConnectivityManager.NetworkCallback() {
            override fun onAvailable(network: Network) {
                DoHResolver.resetBreaker()
                FirewallState.setNetworkLabel(detectPhysicalNetworkLabel(cm))
                refreshForegroundNotification(force = true)
            }

            override fun onCapabilitiesChanged(network: Network, caps: NetworkCapabilities) {
                if (!caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) {
                    FirewallState.setNetworkLabel(describeCapabilities(caps))
                }
            }

            override fun onLost(network: Network) {
                FirewallState.setNetworkLabel(detectPhysicalNetworkLabel(cm))
            }
        }
        try {
            val req = NetworkRequest.Builder()
                .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
                .build()
            cm.registerNetworkCallback(req, cb)
            networkCallback = cb
        } catch (_: Exception) {
        }
    }

    private fun unregisterNetworkObserver() {
        val cb = networkCallback ?: return
        networkCallback = null
        val cm = getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager ?: return
        try {
            cm.unregisterNetworkCallback(cb)
        } catch (_: Exception) {
        }
    }

    private fun detectPhysicalNetworkLabel(cm: ConnectivityManager): String {
        val active = cm.activeNetwork
        val caps = active?.let { cm.getNetworkCapabilities(it) }
        return describeCapabilities(caps)
    }

    private fun describeCapabilities(caps: NetworkCapabilities?): String {
        if (caps == null) return "Ngoại tuyến"
        return when {
            caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) -> "Wi-Fi"
            caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) -> "4G / 5G"
            caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET) -> "Ethernet"
            caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN) -> "VPN"
            else -> "Mạng hoạt động"
        }
    }

    private fun notifyQuickSettingsTile() {
        try {
            TileService.requestListeningState(
                this,
                ComponentName(this, SentinelTileService::class.java)
            )
        } catch (_: Exception) {
        }
    }

    private fun recordLifetimeBlock(category: BlockCategory) {
        pendingTotalBlocked.incrementAndGet()
        if (category == BlockCategory.AD || category == BlockCategory.TRACKER) {
            pendingAdsBlocked.incrementAndGet()
        } else {
            pendingThreatsBlocked.incrementAndGet()
        }
        val now = System.currentTimeMillis()
        val prev = lastLifetimeFlushMs.get()
        if (now - prev >= 15_000L && lastLifetimeFlushMs.compareAndSet(prev, now)) {
            flushLifetimeCounters()
        }
    }

    private fun flushLifetimeCounters() {
        val total = pendingTotalBlocked.getAndSet(0L)
        val ads = pendingAdsBlocked.getAndSet(0L)
        val threats = pendingThreatsBlocked.getAndSet(0L)
        if (total > 0L) {
            prefs.addLifetimeBlockedBatch(total, ads, threats)
        }
    }

    private fun startVpn() {
        if (loopJob?.isActive == true) return
        val upstreamDns = prefs.upstreamDns
        val useIpv6 = prefs.ipv6VpnEnabled
        val dohStrict = prefs.dohEnabled && prefs.dohStrictMode

        val builder = Builder()
            .setSession("SentinelDroid Liquid Shield v12")
            .setMtu(1500)
            .addAddress(VPN_ADDRESS, 32)
            .addDnsServer(VPN_DNS_SERVER)
            .addRoute(VPN_DNS_SERVER, 32)

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            builder.setMetered(false)
        }

        if (useIpv6) {
            try {
                builder
                    .addAddress(VPN_IPV6_ADDRESS, 128)
                    .addDnsServer(VPN_IPV6_DNS_SERVER)
                    .addRoute(VPN_IPV6_DNS_SERVER, 128)
            } catch (_: Exception) {
            }
        }

        try {
            builder.addDisallowedApplication(packageName)
        } catch (_: Exception) {
        }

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
            FirewallState.setRunning(false, upstreamDns, useIpv6, dohStrict)
            notifyQuickSettingsTile()
            stopSelf()
            return
        }

        registerNetworkObserver()
        FirewallState.setRunning(true, upstreamDns, useIpv6, dohStrict)
        notifyQuickSettingsTile()
        refreshForegroundNotification(force = true)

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

                    // Block DNS ANY (QTYPE 255) reconnaissance / amplification queries immediately
                    if (cachedBlockAnyQueries && parsed.qtype == PacketUtils.QTYPE_ANY) {
                        FirewallState.recordQuery(
                            domain = parsed.domain,
                            blocked = true,
                            reason = "Chặn truy vấn DNS ANY (chống do thám)",
                            category = BlockCategory.THREAT,
                            qtype = qLabel
                        )
                        recordLifetimeBlock(BlockCategory.THREAT)
                        val refused = PacketUtils.buildRefusedResponse(parsed.dnsPayload)
                        val replyPacket = PacketUtils.buildUdpReplyPacket(parsed, refused)
                        synchronized(writeLock) {
                            output.write(replyPacket)
                            output.flush()
                        }
                        continue
                    }

                    val adsPaused = isAdFilteringPausedNow()
                    val match = ThreatBlocklist.check(
                        domain = parsed.domain,
                        customBlocked = cachedCustomBlocked,
                        customAllowed = cachedCustomAllowed,
                        adBlockEnabled = cachedAdBlockEnabled && !adsPaused,
                        strictAdBlock = cachedStrictAdBlock && !adsPaused,
                        trackerBlockEnabled = cachedTrackerEnabled && !adsPaused,
                        socialTrackerEnabled = cachedSocialTrackerEnabled && !adsPaused,
                        familySafeEnabled = cachedFamilySafeEnabled
                    )

                    if (match.blocked) {
                        FirewallState.recordQuery(
                            domain = parsed.domain,
                            blocked = true,
                            reason = match.reason,
                            category = match.category,
                            qtype = qLabel
                        )
                        recordLifetimeBlock(match.category)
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
                        val strictDoh = useDoh && cachedDohStrictMode
                        val dohEndpoint = prefs.activeDohEndpoint()
                        val upstreamId = if (useDoh) "doh:$dohEndpoint" else "udp:$currentUpstream"
                        val cacheKey = DnsCache.buildKey(parsed.domain, parsed.dnsPayload, upstreamId)

                        val cachedResponse = DnsCache.get(cacheKey, parsed.dnsPayload)
                        if (cachedResponse != null) {
                            val meta = PacketUtils.extractAnswerMetadata(cachedResponse)
                            FirewallState.recordQuery(
                                domain = parsed.domain,
                                blocked = false,
                                reason = "${match.reason} [CACHE]",
                                qtype = qLabel,
                                resolvedIps = meta.resolvedIps,
                                cnames = meta.cnameTargets,
                                latencyMs = 1L,
                                dnssec = meta.dnssecAuthenticated
                            )
                            val replyPacket = PacketUtils.buildUdpReplyPacket(parsed, cachedResponse)
                            synchronized(writeLock) {
                                output.write(replyPacket)
                                output.flush()
                            }
                            continue
                        }

                        // Single-flight coalescing: join an identical in-flight query if already running
                        val existingFlight = inFlightLookups[cacheKey]
                        if (existingFlight != null) {
                            launch(Dispatchers.IO) {
                                val sharedResp = try {
                                    existingFlight.await()?.copyOf()
                                } catch (_: Exception) {
                                    null
                                }
                                if (sharedResp != null && sharedResp.size >= 12) {
                                    sharedResp[0] = parsed.dnsPayload[0]
                                    sharedResp[1] = parsed.dnsPayload[1]
                                    DoHResolver.recordCoalescedHit()
                                    val meta = PacketUtils.extractAnswerMetadata(sharedResp)
                                    FirewallState.recordQuery(
                                        domain = parsed.domain,
                                        blocked = false,
                                        reason = "${match.reason} [COALESCED]",
                                        qtype = qLabel,
                                        resolvedIps = meta.resolvedIps,
                                        cnames = meta.cnameTargets,
                                        latencyMs = 1L,
                                        dnssec = meta.dnssecAuthenticated
                                    )
                                    val replyPacket = PacketUtils.buildUdpReplyPacket(parsed, sharedResp)
                                    try {
                                        synchronized(writeLock) {
                                            output.write(replyPacket)
                                            output.flush()
                                        }
                                    } catch (_: Exception) {
                                    }
                                }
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

                        val myDeferred = CompletableDeferred<ByteArray?>()
                        inFlightLookups.putIfAbsent(cacheKey, myDeferred)

                        launch(Dispatchers.IO) lookup@{
                            var finalResponse: ByteArray? = null
                            val startedMs = System.currentTimeMillis()
                            try {
                                var response: ByteArray?
                                var protocolLabel = "UDP"

                                if (useDoh) {
                                    response = DoHResolver.resolve(parsed.dnsPayload, dohEndpoint)
                                    if (response != null) {
                                        protocolLabel = "DoH"
                                    } else if (strictDoh) {
                                        // Anti-Downgrade: NEVER fall back to unencrypted UDP 53
                                        DoHResolver.recordStrictDrop(dohEndpoint)
                                        protocolLabel = "DoH STRICT"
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

                                val elapsedMs = (System.currentTimeMillis() - startedMs).coerceAtLeast(1L)

                                if (response == null && strictDoh) {
                                    FirewallState.recordQuery(
                                        domain = parsed.domain,
                                        blocked = true,
                                        reason = "DoH Strict: chặn hạ cấp UDP 53",
                                        category = BlockCategory.THREAT,
                                        qtype = qLabel,
                                        latencyMs = elapsedMs
                                    )
                                    val servFail = PacketUtils.buildServFailResponse(parsed.dnsPayload)
                                    val replyPacket = PacketUtils.buildUdpReplyPacket(parsed, servFail)
                                    try {
                                        synchronized(writeLock) {
                                            output.write(replyPacket)
                                            output.flush()
                                        }
                                    } catch (_: Exception) {
                                    }
                                    return@lookup
                                }

                                if (response != null) {
                                    val meta = PacketUtils.extractAnswerMetadata(response)

                                    // Detect upstream DNS sinkhole (e.g. AdGuard/Mullvad/Cloudflare returning 0.0.0.0 / ::)
                                    if (meta.isUpstreamZeroBlocked) {
                                        val upCat = if (cachedAdBlockEnabled) BlockCategory.AD else BlockCategory.THREAT
                                        FirewallState.recordQuery(
                                            domain = parsed.domain,
                                            blocked = true,
                                            reason = "Upstream DNS chặn ($currentUpstream -> 0.0.0.0)",
                                            category = upCat,
                                            qtype = qLabel,
                                            resolvedIps = meta.resolvedIps,
                                            cnames = meta.cnameTargets,
                                            latencyMs = elapsedMs,
                                            dnssec = meta.dnssecAuthenticated
                                        )
                                        recordLifetimeBlock(upCat)
                                        val replyPacket = PacketUtils.buildUdpReplyPacket(parsed, response)
                                        try {
                                            synchronized(writeLock) {
                                                output.write(replyPacket)
                                                output.flush()
                                            }
                                        } catch (_: Exception) {
                                        }
                                        refreshForegroundNotification(force = false)
                                        return@lookup
                                    }

                                    // Post-resolution inspection: True DNS Rebinding & CNAME Cloaking
                                    val postBlock = inspectResolvedAnswer(parsed.domain, meta, adsPaused)
                                    if (postBlock != null) {
                                        FirewallState.recordQuery(
                                            domain = parsed.domain,
                                            blocked = true,
                                            reason = postBlock.reason,
                                            category = postBlock.category,
                                            qtype = qLabel,
                                            resolvedIps = meta.resolvedIps,
                                            cnames = meta.cnameTargets,
                                            latencyMs = elapsedMs,
                                            dnssec = meta.dnssecAuthenticated
                                        )
                                        recordLifetimeBlock(postBlock.category)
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
                                        return@lookup
                                    }

                                    if (protocolLabel != "STALE-CACHE") {
                                        DnsCache.put(cacheKey, response)
                                    }
                                    finalResponse = response

                                    FirewallState.recordQuery(
                                        domain = parsed.domain,
                                        blocked = false,
                                        reason = "${match.reason} [$protocolLabel]",
                                        qtype = qLabel,
                                        resolvedIps = meta.resolvedIps,
                                        cnames = meta.cnameTargets,
                                        latencyMs = elapsedMs,
                                        dnssec = meta.dnssecAuthenticated
                                    )

                                    val replyPacket = PacketUtils.buildUdpReplyPacket(parsed, response)
                                    try {
                                        synchronized(writeLock) {
                                            output.write(replyPacket)
                                            output.flush()
                                        }
                                    } catch (_: Exception) {
                                    }
                                } else {
                                    FirewallState.recordQuery(
                                        domain = parsed.domain,
                                        blocked = false,
                                        reason = "Không phản hồi [$protocolLabel]",
                                        qtype = qLabel,
                                        latencyMs = elapsedMs
                                    )
                                }
                            } finally {
                                myDeferred.complete(finalResponse)
                                inFlightLookups.remove(cacheKey, myDeferred)
                                upstreamLimiter.release()
                            }
                        }
                    }
                }
            } catch (e: CancellationException) {
                throw e
            } catch (_: Exception) {
            } finally {
                flushLifetimeCounters()
                unregisterNetworkObserver()
                FirewallState.setRunning(false, prefs.upstreamDns, prefs.ipv6VpnEnabled, false)
                notifyQuickSettingsTile()
            }
        }
    }

    private fun buildBlockedPayload(parsed: ParsedDnsPacket, category: BlockCategory): ByteArray {
        return if (cachedZeroIpResponse && (category == BlockCategory.AD || category == BlockCategory.TRACKER)) {
            PacketUtils.buildZeroIpResponse(parsed.dnsPayload, parsed.qtype)
        } else if (cachedZeroIpResponse && (parsed.qtype == 1 || parsed.qtype == 28)) {
            PacketUtils.buildZeroIpResponse(parsed.dnsPayload, parsed.qtype)
        } else {
            PacketUtils.buildNxDomainResponse(parsed.dnsPayload)
        }
    }

    private fun inspectResolvedAnswer(
        queriedDomain: String,
        meta: DnsAnswerMetadata,
        adsPaused: Boolean
    ): BlockMatch? {
        if (!cachedCnameUnmasking && !cachedRebindProtection) return null
        if (ThreatBlocklist.isExplicitlyAllowed(queriedDomain, cachedCustomAllowed) != null) return null

        if (cachedRebindProtection && meta.hasPrivateOrLoopbackIp && !ThreatBlocklist.isLocalLanDomain(queriedDomain)) {
            val ipNote = meta.resolvedIps.firstOrNull()?.let { " ($it)" } ?: ""
            return BlockMatch(
                blocked = true,
                reason = "Chặn DNS Rebinding -> IP nội bộ$ipNote",
                category = BlockCategory.THREAT
            )
        }
        if (cachedCnameUnmasking && meta.cnameTargets.isNotEmpty()) {
            return ThreatBlocklist.checkCnameChain(
                cnameTargets = meta.cnameTargets,
                customBlocked = cachedCustomBlocked,
                customAllowed = cachedCustomAllowed,
                adBlockEnabled = cachedAdBlockEnabled && !adsPaused,
                strictAdBlock = cachedStrictAdBlock && !adsPaused,
                trackerBlockEnabled = cachedTrackerEnabled && !adsPaused,
                socialTrackerEnabled = cachedSocialTrackerEnabled && !adsPaused,
                familySafeEnabled = cachedFamilySafeEnabled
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
        flushLifetimeCounters()
        resumeJob?.cancel()
        resumeJob = null
        filteringPauseUntilMs = 0L
        unregisterNetworkObserver()
        try {
            vpnInterface?.close()
        } catch (_: Exception) {
        }
        vpnInterface = null
        loopJob?.cancel()
        loopJob = null
        inFlightLookups.values.forEach { it.complete(null) }
        inFlightLookups.clear()
        DnsCache.clear()
        FirewallState.setRunning(false, prefs.upstreamDns, prefs.ipv6VpnEnabled, false)
        notifyQuickSettingsTile()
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
        val isPaused = isAdFilteringPausedNow()
        val pauseOrResumeIntent = PendingIntent.getService(
            this,
            2,
            Intent(this, SentinelVpnService::class.java).apply {
                action = if (isPaused) ACTION_RESUME else ACTION_PAUSE_5M
            },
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
                Notification.Action.Builder(
                    null,
                    if (isPaused) "Tiếp tục lọc" else "Tạm nghỉ 5p",
                    pauseOrResumeIntent
                ).build()
            )
            .addAction(
                Notification.Action.Builder(null, "Dừng", stopIntent).build()
            )
            .build()
    }

    companion object {
        const val ACTION_START = "com.sentineldroid.security.VPN_START"
        const val ACTION_STOP = "com.sentineldroid.security.VPN_STOP"
        const val ACTION_RELOAD = "com.sentineldroid.security.VPN_RELOAD"
        const val ACTION_PAUSE_5M = "com.sentineldroid.security.VPN_PAUSE_5M"
        const val ACTION_RESUME = "com.sentineldroid.security.VPN_RESUME"
        private const val PAUSE_DURATION_MS = 5L * 60L * 1000L
        private const val CHANNEL_ID = "sentinel_vpn_channel"
        private const val NOTIFICATION_ID = 1001
        private const val MAX_CONCURRENT_LOOKUPS = 40
        private const val VPN_ADDRESS = "10.215.173.1"
        private const val VPN_DNS_SERVER = "10.215.173.2"
        private const val VPN_IPV6_ADDRESS = "fd00:53:1::1"
        private const val VPN_IPV6_DNS_SERVER = "fd00:53:1::2"
    }
}
