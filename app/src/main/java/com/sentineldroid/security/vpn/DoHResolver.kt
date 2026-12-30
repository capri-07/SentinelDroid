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
    val avgLatencyMs: Long = 0L,
    val lastEndpoint: String = "",
    val lastError: String = ""
)

/**
 * RFC 8484 DNS-over-HTTPS (DoH) resolver with multi-provider encrypted failover,
 * lock-free circuit breaker, moving-average latency telemetry, and live DoH benchmark probe.
 */
object DoHResolver {
    private const val CONNECT_TIMEOUT_MS = 3_800
    private const val READ_TIMEOUT_MS = 3_800
    private const val MAX_RESPONSE_BYTES = 4_096
    private const val MIN_DNS_HEADER_BYTES = 12
    private const val DNS_MESSAGE_MIME = "application/dns-message"
    private const val FALLBACK_CLOUDFLARE = "https://security.cloudflare-dns.com/dns-query"
    private const val FALLBACK_QUAD9 = "https://dns.quad9.net/dns-query"

    private const val CIRCUIT_FAILURE_THRESHOLD = 3
    private const val CIRCUIT_COOLDOWN_MS = 25_000L

    private val successCounter = AtomicInteger(0)
    private val fallbackCounter = AtomicInteger(0)
    private val consecutiveFailures = AtomicInteger(0)
    private val circuitOpenUntilMs = AtomicLong(0L)
    private val totalLatencyMs = AtomicLong(0L)

    private val _stats = MutableStateFlow(DohStats())
    val stats: StateFlow<DohStats> = _stats.asStateFlow()

    fun isCircuitOpen(nowMs: Long = System.currentTimeMillis()): Boolean {
        return nowMs < circuitOpenUntilMs.get()
    }

    fun resetBreaker() {
        consecutiveFailures.set(0)
        circuitOpenUntilMs.set(0L)
    }

    fun resolve(queryPayload: ByteArray, endpointUrl: String): ByteArray? {
        if (queryPayload.size < MIN_DNS_HEADER_BYTES) return null

        val now = System.currentTimeMillis()
        if (now < circuitOpenUntilMs.get()) {
            recordFallback(endpointUrl, tripBreaker = false, errorReason = "")
            return null
        }

        val origId0 = queryPayload[0]
        val origId1 = queryPayload[1]

        val wireQuery = queryPayload.copyOf()
        wireQuery[0] = 0
        wireQuery[1] = 0

        val candidates = buildFailoverChain(endpointUrl)
        var lastErr = ""
        for (url in candidates) {
            val startedAt = System.currentTimeMillis()
            val (responseBytes, err) = executeDohPost(wireQuery, url)
            if (responseBytes != null) {
                responseBytes[0] = origId0
                responseBytes[1] = origId1

                consecutiveFailures.set(0)
                circuitOpenUntilMs.set(0L)

                val elapsed = (System.currentTimeMillis() - startedAt).coerceAtLeast(1L)
                val ok = successCounter.incrementAndGet()
                val sumLat = totalLatencyMs.addAndGet(elapsed)
                val avgLat = (sumLat / ok.toLong()).coerceAtLeast(1L)
                _stats.value = DohStats(
                    successCount = ok,
                    fallbackCount = fallbackCounter.get(),
                    lastLatencyMs = elapsed,
                    avgLatencyMs = avgLat,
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

    /**
     * Live RFC 8484 probe sending a wire-format A query for example.com to measure round-trip TLS + DNS latency.
     */
    fun benchmarkEndpoint(endpointUrl: String): Pair<Boolean, String> {
        val cleanUrl = endpointUrl.trim()
        if (!cleanUrl.startsWith("https://")) {
            return false to "Endpoint DoH phải bắt đầu bằng https://"
        }
        val probeQuery = byteArrayOf(
            0x00, 0x00, // ID = 0
            0x01, 0x00, // RD = 1
            0x00, 0x01, // QDCOUNT = 1
            0x00, 0x00, // ANCOUNT = 0
            0x00, 0x00, // NSCOUNT = 0
            0x00, 0x00, // ARCOUNT = 0
            0x07, 'e'.code.toByte(), 'x'.code.toByte(), 'a'.code.toByte(),
            'm'.code.toByte(), 'p'.code.toByte(), 'l'.code.toByte(), 'e'.code.toByte(),
            0x03, 'c'.code.toByte(), 'o'.code.toByte(), 'm'.code.toByte(),
            0x00,
            0x00, 0x01, // QTYPE = A
            0x00, 0x01  // QCLASS = IN
        )
        val started = System.currentTimeMillis()
        val (resp, err) = executeDohPost(probeQuery, cleanUrl)
        val elapsed = (System.currentTimeMillis() - started).coerceAtLeast(1L)
        return if (resp != null) {
            resetBreaker()
            val host = try { URL(cleanUrl).host } catch (_: Exception) { cleanUrl }
            true to "DoH phản hồi tốt: $elapsed ms ($host)"
        } else {
            false to "Không kết nối được DoH ($err)"
        }
    }

    private fun buildFailoverChain(primary: String): List<String> {
        val chain = ArrayList<String>(3)
        chain.add(primary)
        if (primary != FALLBACK_CLOUDFLARE) chain.add(FALLBACK_CLOUDFLARE)
        if (primary != FALLBACK_QUAD9 && chain.size < 2) chain.add(FALLBACK_QUAD9)
        return chain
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
                setRequestProperty("User-Agent", "SentinelDroid-Android/11.0")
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
        totalLatencyMs.set(0L)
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
