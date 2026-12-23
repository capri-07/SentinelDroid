package com.sentineldroid.security.vpn

import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import java.io.ByteArrayOutputStream
import java.net.URL
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong
import javax.net.ssl.HttpsURLConnection

data class DohStats(
    val successCount: Int = 0,
    val fallbackCount: Int = 0,
    val lastLatencyMs: Long = 0L,
    val lastEndpoint: String = ""
)

/**
 * RFC 8484 DNS-over-HTTPS (DoH) resolver using Android's native HttpsURLConnection
 * with a lock-free circuit breaker. When an ISP blocks or stalls DoH, the breaker
 * opens after 3 consecutive failures for 30s so lookups fall back to UDP immediately
 * instead of stalling every query for several seconds.
 */
object DoHResolver {
    private const val CONNECT_TIMEOUT_MS = 2_000
    private const val READ_TIMEOUT_MS = 3_000
    private const val MAX_RESPONSE_BYTES = 4_096
    private const val MIN_DNS_HEADER_BYTES = 12
    private const val DNS_MESSAGE_MIME = "application/dns-message"

    private const val CIRCUIT_FAILURE_THRESHOLD = 3
    private const val CIRCUIT_COOLDOWN_MS = 30_000L

    private val successCounter = AtomicInteger(0)
    private val fallbackCounter = AtomicInteger(0)
    private val consecutiveFailures = AtomicInteger(0)
    private val circuitOpenUntilMs = AtomicLong(0L)

    private val _stats = MutableStateFlow(DohStats())
    val stats: StateFlow<DohStats> = _stats.asStateFlow()

    fun isCircuitOpen(nowMs: Long = System.currentTimeMillis()): Boolean {
        return nowMs < circuitOpenUntilMs.get()
    }

    /**
     * Resolves a raw DNS wire-format query over HTTPS POST (RFC 8484).
     * Returns the raw DNS wire-format response with the original transaction ID restored,
     * or null on timeout/TLS/HTTP error or open circuit so the caller falls back to UDP.
     */
    fun resolve(queryPayload: ByteArray, endpointUrl: String): ByteArray? {
        if (queryPayload.size < MIN_DNS_HEADER_BYTES) return null

        val now = System.currentTimeMillis()
        if (now < circuitOpenUntilMs.get()) {
            recordFallback(endpointUrl, tripBreaker = false)
            return null
        }

        val origId0 = queryPayload[0]
        val origId1 = queryPayload[1]

        // RFC 8484 section 4.1 recommends setting transaction ID to 0 for caching/privacy
        val wireQuery = queryPayload.copyOf()
        wireQuery[0] = 0
        wireQuery[1] = 0

        val startedAt = now
        var conn: HttpsURLConnection? = null
        return try {
            conn = (URL(endpointUrl).openConnection() as HttpsURLConnection).apply {
                requestMethod = "POST"
                doOutput = true
                connectTimeout = CONNECT_TIMEOUT_MS
                readTimeout = READ_TIMEOUT_MS
                useCaches = false
                setRequestProperty("Content-Type", DNS_MESSAGE_MIME)
                setRequestProperty("Accept", DNS_MESSAGE_MIME)
                setRequestProperty("Connection", "keep-alive")
                setRequestProperty("User-Agent", "SentinelDroid-Android/10.1")
                setFixedLengthStreamingMode(wireQuery.size)
            }

            conn.outputStream.use { out ->
                out.write(wireQuery)
                out.flush()
            }

            if (conn.responseCode !in 200..299) {
                recordFallback(endpointUrl, tripBreaker = true)
                return null
            }

            val responseBytes = readBounded(conn.inputStream, MAX_RESPONSE_BYTES)
            if (responseBytes == null || responseBytes.size < MIN_DNS_HEADER_BYTES) {
                recordFallback(endpointUrl, tripBreaker = true)
                return null
            }

            // Restore original transaction ID so the querying Android app accepts the packet
            responseBytes[0] = origId0
            responseBytes[1] = origId1

            // Half-open probe or normal query succeeded: close circuit
            consecutiveFailures.set(0)
            circuitOpenUntilMs.set(0L)

            val elapsed = (System.currentTimeMillis() - startedAt).coerceAtLeast(0L)
            val ok = successCounter.incrementAndGet()
            _stats.value = DohStats(
                successCount = ok,
                fallbackCount = fallbackCounter.get(),
                lastLatencyMs = elapsed,
                lastEndpoint = endpointUrl
            )
            responseBytes
        } catch (_: Exception) {
            recordFallback(endpointUrl, tripBreaker = true)
            null
        } finally {
            conn?.disconnect()
        }
    }

    fun resetStats() {
        successCounter.set(0)
        fallbackCounter.set(0)
        consecutiveFailures.set(0)
        circuitOpenUntilMs.set(0L)
        _stats.value = DohStats()
    }

    private fun recordFallback(endpointUrl: String, tripBreaker: Boolean) {
        if (tripBreaker) {
            val streak = consecutiveFailures.incrementAndGet()
            if (streak >= CIRCUIT_FAILURE_THRESHOLD) {
                circuitOpenUntilMs.set(System.currentTimeMillis() + CIRCUIT_COOLDOWN_MS)
                consecutiveFailures.set(0)
            }
        }
        val fb = fallbackCounter.incrementAndGet()
        _stats.value = _stats.value.copy(
            successCount = successCounter.get(),
            fallbackCount = fb,
            lastEndpoint = endpointUrl
        )
    }

    private fun readBounded(stream: java.io.InputStream, maxBytes: Int): ByteArray? {
        stream.use { input ->
            val out = ByteArrayOutputStream()
            val buf = ByteArray(1024)
            var total = 0
            while (true) {
                val read = input.read(buf)
                if (read == -1) break
                total += read
                if (total > maxBytes) return null
                out.write(buf, 0, read)
            }
            return out.toByteArray()
        }
    }
}
