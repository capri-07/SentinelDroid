package com.sentineldroid.security.vpn

import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import java.time.LocalTime
import java.time.format.DateTimeFormatter
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicLong

data class DnsLogEntry(
    val id: Long,
    val timestamp: String,
    val domain: String,
    val qtype: String = "A",
    val blocked: Boolean,
    val reason: String,
    val category: BlockCategory = if (blocked) BlockCategory.THREAT else BlockCategory.NONE,
    val resolvedIps: List<String> = emptyList(),
    val cnames: List<String> = emptyList(),
    val latencyMs: Long = 0L,
    val dnssec: Boolean = false
)

data class FirewallUiState(
    val isRunning: Boolean = false,
    val isPaused: Boolean = false,
    val isFilteringPaused: Boolean = false,
    val filteringPauseUntilMs: Long = 0L,
    val startedAtMs: Long = 0L,
    val ipv6Active: Boolean = true,
    val dohStrictActive: Boolean = false,
    val activeNetworkLabel: String = "",
    val totalQueries: Long = 0,
    val blockedQueries: Long = 0,
    val blockedAds: Long = 0,
    val blockedTrackers: Long = 0,
    val blockedThreats: Long = 0,
    val dnssecVerified: Long = 0,
    val upstreamDns: String = "9.9.9.9",
    val topBlockedDomains: List<Pair<String, Int>> = emptyList(),
    val logs: List<DnsLogEntry> = emptyList()
)

object FirewallState {
    private const val MAX_LOGS = 300
    private const val MAX_TRACKED_DOMAINS = 500
    private val nextId = AtomicLong(1L)
    private val timeFmt: DateTimeFormatter = DateTimeFormatter.ofPattern("HH:mm:ss")
    private val blockedHits = ConcurrentHashMap<String, Int>()

    private val _state = MutableStateFlow(FirewallUiState())
    val state: StateFlow<FirewallUiState> = _state.asStateFlow()

    fun setRunning(
        running: Boolean,
        upstreamDns: String,
        ipv6Active: Boolean = true,
        dohStrictActive: Boolean = false,
        networkLabel: String? = null
    ) {
        _state.update { cur ->
            val startedAt = when {
                running && cur.startedAtMs == 0L -> System.currentTimeMillis()
                !running -> 0L
                else -> cur.startedAtMs
            }
            cur.copy(
                isRunning = running,
                startedAtMs = startedAt,
                isFilteringPaused = if (!running) false else cur.isFilteringPaused,
                filteringPauseUntilMs = if (!running) 0L else cur.filteringPauseUntilMs,
                upstreamDns = upstreamDns,
                ipv6Active = ipv6Active,
                dohStrictActive = dohStrictActive,
                activeNetworkLabel = networkLabel ?: cur.activeNetworkLabel
            )
        }
    }

    fun setNetworkLabel(label: String) {
        _state.update { it.copy(activeNetworkLabel = label) }
    }

    fun setPaused(paused: Boolean) {
        _state.update { it.copy(isPaused = paused) }
    }

    fun setFilteringPaused(paused: Boolean, untilMs: Long = 0L) {
        _state.update {
            it.copy(
                isFilteringPaused = paused,
                filteringPauseUntilMs = if (paused) untilMs else 0L
            )
        }
    }

    fun recordQuery(
        domain: String,
        blocked: Boolean,
        reason: String,
        category: BlockCategory = if (blocked) BlockCategory.THREAT else BlockCategory.NONE,
        qtype: String = "A",
        resolvedIps: List<String> = emptyList(),
        cnames: List<String> = emptyList(),
        latencyMs: Long = 0L,
        dnssec: Boolean = false
    ) {
        val entry = DnsLogEntry(
            id = nextId.getAndIncrement(),
            timestamp = LocalTime.now().format(timeFmt),
            domain = domain,
            qtype = qtype,
            blocked = blocked,
            reason = reason,
            category = category,
            resolvedIps = resolvedIps,
            cnames = cnames,
            latencyMs = latencyMs,
            dnssec = dnssec
        )

        var updatedTop: List<Pair<String, Int>>? = null
        if (blocked) {
            if (blockedHits.size < MAX_TRACKED_DOMAINS || blockedHits.containsKey(domain)) {
                blockedHits.merge(domain, 1, Int::plus)
            }
            updatedTop = blockedHits.entries
                .sortedByDescending { it.value }
                .take(8)
                .map { it.key to it.value }
        }

        _state.update { cur ->
            val updatedLogs = if (cur.isPaused) cur.logs else (listOf(entry) + cur.logs).take(MAX_LOGS)
            val isAd = blocked && category == BlockCategory.AD
            val isTracker = blocked && category == BlockCategory.TRACKER
            val isThreat = blocked && (category == BlockCategory.THREAT || category == BlockCategory.CUSTOM || category == BlockCategory.FAMILY)
            cur.copy(
                totalQueries = cur.totalQueries + 1,
                blockedQueries = cur.blockedQueries + if (blocked) 1 else 0,
                blockedAds = cur.blockedAds + if (isAd) 1 else 0,
                blockedTrackers = cur.blockedTrackers + if (isTracker) 1 else 0,
                blockedThreats = cur.blockedThreats + if (isThreat) 1 else 0,
                dnssecVerified = cur.dnssecVerified + if (!blocked && dnssec) 1 else 0,
                topBlockedDomains = updatedTop ?: cur.topBlockedDomains,
                logs = updatedLogs
            )
        }
    }

    fun clearLogs() {
        blockedHits.clear()
        _state.update {
            it.copy(
                logs = emptyList(),
                totalQueries = 0,
                blockedQueries = 0,
                blockedAds = 0,
                blockedTrackers = 0,
                blockedThreats = 0,
                dnssecVerified = 0,
                topBlockedDomains = emptyList()
            )
        }
    }
}
