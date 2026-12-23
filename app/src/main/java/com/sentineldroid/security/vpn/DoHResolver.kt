package com.sentineldroid.security.vpn

import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import java.io.ByteArrayOutputStream
import java.net.SocketTimeoutException
import java.net.URL
import java.net.UnknownHostException
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong
import javax.net.ssl.HttpsURLConnection
import javax.net.ssl.SSLException

data class DohStats(
    val successCount: Int = 0,
    val fallbackCount: Int = 0,
    val lastLatencyMs: Long = 0L,
    val lastEndpoint: String = "",
    val lastError: String = ""
)

/**
 * RFC 8484 DNS-over-HTTPS (DoH) resolver using Android's native HttpsURLConnection
 * with a lock-free circuit breaker and automatic secondary DoH failover.
 */
object DoHResolver {
    private const val CONNECT_TIMEOUT_MS = 4_000
    private const val READ_TIMEOUT_MS = 4_000
    private const val MAX_RESPONSE_BYTES = 4_096
    private const val MIN_DNS_HEADER_BYTES = 12
    private const val DNS_MESSAGE_MIME = "application/dns-message"
    private const val FALLBACK_DOH_ENDPOINT = "https://security.cloudflare-dns.com/dns-query"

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
     * Immediately closes the circuit breaker (e.g. when the user switches upstream DNS).
     */
    fun resetBreaker() {
        consecutiveFailures.set(0)
        circuitOpenUntilMs.set(0L)
    }

    /**
     * Resolves a raw DNS wire-format query over HTTPS POST (RFC 8484).
     * Tries the requested endpoint first; if it fails and differs from Cloudflare Security DoH,
     * fails over once to Cloudflare Security DoH before tripping the circuit breaker.
     */
    fun resolve(queryPayload: ByteArray, endpointUrl: String): ByteArray? {
        if (queryPayload.size < MIN_DNS_HEADER_BYTES) return null

        val now = System.currentTimeMillis()
        if (now < circuitOpenUntilMs.get()) {
            recordFallback(endpointUrl, tripBreaker = false, errorReason = "")
            return null
        }

        val origId0 = queryPayload[0]
        val origId1 = queryPayload[1]

        // RFC 8484 section 4.1 recommends setting transaction ID to 0 for caching/privacy
        val wireQuery = queryPayload.copyOf()
        wireQuery[0] = 0
        wireQuery[1] = 0

        val candidates = if (endpointUrl != FALLBACK_DOH_ENDPOINT) {
            listOf(endpointUrl, FALLBACK_DOH_ENDPOINT)
        } else {
            listOf(endpointUrl)
        }

        var lastErr = ""
        for (url in candidates) {
            val startedAt = System.currentTimeMillis()
            val (responseBytes, err) = executeDohPost(wireQuery, url)
            if (responseBytes != null) {
                responseBytes[0] = origId0
                responseBytes[1] = origId1

                consecutiveFailures.set(0)
                circuitOpenUntilMs.set(0L)

                val elapsed = (System.currentTimeMillis() - startedAt).coerceAtLeast(0L)
                val ok = successCounter.incrementAndGet()
                _stats.value = DohStats(
                    successCount = ok,
                    fallbackCount = fallbackCounter.get(),
                    lastLatencyMs = elapsed,
                    lastEndpoint = url,
                    lastError = ""
                )
                return responseBytes
            }
            lastErr = err
        }

        recordFallback(endpointUrl, tripBreaker = true, errorReason = lastErr)
        return null
    }

    private fun executeDohPost(wireQuery: ByteArray, endpointUrl: String): Pair<ByteArray?, String> {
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
                setRequestProperty("User-Agent", "SentinelDroid-Android/10.9")
                setFixedLengthStreamingMode(wireQuery.size)
            }

            conn.outputStream.use { out ->
                out.write(wireQuery)
                out.flush()
            }

            val code = conn.responseCode
            if (code !in 200..299) {
                return Pair(null, "HTTP $code")
            }

            val responseBytes = readBounded(conn.inputStream, MAX_RESPONSE_BYTES)
            if (responseBytes == null || responseBytes.size < MIN_DNS_HEADER_BYTES) {
                return Pair(null, "phản hồi rỗng")
            }

            Pair(responseBytes, "")
        } catch (_: SocketTimeoutException) {
            Pair(null, "timeout")
        } catch (_: SSLException) {
            Pair(null, "TLS")
        } catch (_: UnknownHostException) {
            Pair(null, "DNS host")
        } catch (e: Exception) {
            Pair(null, e.javaClass.simpleName.ifEmpty { "lỗi mạng" })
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

    private fun recordFallback(endpointUrl: String, tripBreaker: Boolean, errorReason: String) {
        if (tripBreaker) {
            val streak = consecutiveFailures.incrementAndGet()
            if (streak >= CIRCUIT_FAILURE_THRESHOLD) {
                circuitOpenUntilMs.set(System.currentTimeMillis() + CIRCUIT_COOLDOWN_MS)
                consecutiveFailures.set(0)
            }
        }
        val fb = fallbackCounter.incrementAndGet()
        val prev = _stats.value
        _stats.value = prev.copy(
            successCount = successCounter.get(),
            fallbackCount = fb,
            lastEndpoint = endpointUrl,
            lastError = if (errorReason.isNotEmpty()) errorReason else prev.lastError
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
