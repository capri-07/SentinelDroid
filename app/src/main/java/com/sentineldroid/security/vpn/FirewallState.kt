package com.sentineldroid.security.vpn

import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import java.time.LocalTime
import java.time.format.DateTimeFormatter
import java.util.concurrent.atomic.AtomicLong

data class DnsLogEntry(
    val id: Long,
    val timestamp: String,
    val domain: String,
    val qtype: String = "A",
    val blocked: Boolean,
    val reason: String,
    val category: BlockCategory = if (blocked) BlockCategory.THREAT else BlockCategory.NONE
)

data class FirewallUiState(
    val isRunning: Boolean = false,
    val isPaused: Boolean = false,
    val ipv6Active: Boolean = true,
    val totalQueries: Long = 0,
    val blockedQueries: Long = 0,
    val blockedAds: Long = 0,
    val upstreamDns: String = "9.9.9.9",
    val logs: List<DnsLogEntry> = emptyList()
)

object FirewallState {
    private const val MAX_LOGS = 250
    private val nextId = AtomicLong(1L)
    private val timeFmt: DateTimeFormatter = DateTimeFormatter.ofPattern("HH:mm:ss")

    private val _state = MutableStateFlow(FirewallUiState())
    val state: StateFlow<FirewallUiState> = _state.asStateFlow()

    fun setRunning(running: Boolean, upstreamDns: String, ipv6Active: Boolean = true) {
        _state.update { it.copy(isRunning = running, upstreamDns = upstreamDns, ipv6Active = ipv6Active) }
    }

    fun setPaused(paused: Boolean) {
        _state.update { it.copy(isPaused = paused) }
    }

    fun recordQuery(
        domain: String,
        blocked: Boolean,
        reason: String,
        category: BlockCategory = if (blocked) BlockCategory.THREAT else BlockCategory.NONE,
        qtype: String = "A"
    ) {
        val entry = DnsLogEntry(
            id = nextId.getAndIncrement(),
            timestamp = LocalTime.now().format(timeFmt),
            domain = domain,
            qtype = qtype,
            blocked = blocked,
            reason = reason,
            category = category
        )
        _state.update { cur ->
            val updatedLogs = if (cur.isPaused) cur.logs else (listOf(entry) + cur.logs).take(MAX_LOGS)
            cur.copy(
                totalQueries = cur.totalQueries + 1,
                blockedQueries = cur.blockedQueries + if (blocked) 1 else 0,
                blockedAds = cur.blockedAds + if (blocked && category == BlockCategory.AD) 1 else 0,
                logs = updatedLogs
            )
        }
    }

    fun clearLogs() {
        _state.update {
            it.copy(logs = emptyList(), totalQueries = 0, blockedQueries = 0, blockedAds = 0)
        }
    }
}
