package com.sentineldroid.security.vpn

import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

data class DnsLogEntry(
    val id: Long,
    val timestamp: String,
    val domain: String,
    val blocked: Boolean,
    val reason: String,
    val category: BlockCategory = if (blocked) BlockCategory.THREAT else BlockCategory.NONE
)

data class FirewallUiState(
    val isRunning: Boolean = false,
    val totalQueries: Long = 0,
    val blockedQueries: Long = 0,
    val blockedAds: Long = 0,
    val upstreamDns: String = "9.9.9.9",
    val logs: List<DnsLogEntry> = emptyList()
)

object FirewallState {
    private const val MAX_LOGS = 200
    private var nextId = 1L
    private val timeFmt = SimpleDateFormat("HH:mm:ss", Locale.US)

    private val _state = MutableStateFlow(FirewallUiState())
    val state: StateFlow<FirewallUiState> = _state.asStateFlow()

    fun setRunning(running: Boolean, upstreamDns: String) {
        _state.update { it.copy(isRunning = running, upstreamDns = upstreamDns) }
    }

    fun recordQuery(
        domain: String,
        blocked: Boolean,
        reason: String,
        category: BlockCategory = if (blocked) BlockCategory.THREAT else BlockCategory.NONE
    ) {
        val entry = DnsLogEntry(
            id = nextId++,
            timestamp = timeFmt.format(Date()),
            domain = domain,
            blocked = blocked,
            reason = reason,
            category = category
        )
        _state.update { cur ->
            val updatedLogs = (listOf(entry) + cur.logs).take(MAX_LOGS)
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
