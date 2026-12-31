package com.sentineldroid.security.vpn

import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import java.util.LinkedHashMap
import java.util.concurrent.atomic.AtomicLong

data class DnsCacheStats(
    val hits: Long = 0L,
    val misses: Long = 0L,
    val negativeHits: Long = 0L,
    val staleHits: Long = 0L,
    val entries: Int = 0
) {
    fun hitRatePercent(): Int {
        val total = hits + misses
        return if (total <= 0L) 0 else ((hits * 100L) / total).toInt()
    }
}

/**
 * Thread-safe LRU, TTL-aware DNS wire-format response cache supporting:
 * - Positive answer caching (30s..600s TTL clamp)
 * - RFC 2308 Negative caching (NXDOMAIN / NODATA for 35s to cut AAAA/HTTPS chatter)
 * - Serve-stale grace window (12 minutes) on transient mobile network handoffs
 * - Strict upstream namespacing so switching DoH/DNS servers never leaks cross-upstream records
 */
object DnsCache {
    const val MAX_ENTRIES = 2048
    private const val MIN_TTL_SECONDS = 30L
    private const val MAX_TTL_SECONDS = 600L
    private const val DEFAULT_TTL_SECONDS = 60L
    private const val NEGATIVE_TTL_SECONDS = 35L
    private const val STALE_GRACE_MS = 12L * 60L * 1000L
    private const val MIN_DNS_HEADER_BYTES = 12
    private const val MAX_COMPRESSION_JUMPS = 32

    private data class CacheEntry(
        val responseBytes: ByteArray,
        val expiresAtMs: Long,
        val isNegative: Boolean
    )

    private val lock = Any()
    private val map = object : LinkedHashMap<String, CacheEntry>(MAX_ENTRIES, 0.75f, true) {
        override fun removeEldestEntry(eldest: MutableMap.MutableEntry<String, CacheEntry>?): Boolean {
            return size > MAX_ENTRIES
        }
    }

    private val hitCount = AtomicLong(0L)
    private val missCount = AtomicLong(0L)
    private val negHitCount = AtomicLong(0L)
    private val staleHitCount = AtomicLong(0L)
    private val _stats = MutableStateFlow(DnsCacheStats())
    val stats: StateFlow<DnsCacheStats> = _stats.asStateFlow()

    fun buildKey(domain: String, queryPayload: ByteArray, upstreamId: String = ""): String {
        val qtype = extractQType(queryPayload)
        val cleanDomain = domain.lowercase().trimEnd('.')
        return if (upstreamId.isEmpty()) "$cleanDomain|$qtype" else "$cleanDomain|$qtype|$upstreamId"
    }

    fun get(key: String, queryPayload: ByteArray): ByteArray? {
        if (queryPayload.size < MIN_DNS_HEADER_BYTES) return null
        val now = System.currentTimeMillis()
        var wasNegative = false
        val cachedBytes: ByteArray? = synchronized(lock) {
            val entry = map[key]
            if (entry == null) {
                null
            } else if (now >= entry.expiresAtMs) {
                if (entry.isNegative || now >= entry.expiresAtMs + STALE_GRACE_MS) {
                    map.remove(key)
                }
                null
            } else {
                wasNegative = entry.isNegative
                entry.responseBytes.copyOf()
            }
        }
        return if (cachedBytes != null) {
            cachedBytes[0] = queryPayload[0]
            cachedBytes[1] = queryPayload[1]
            val h = hitCount.incrementAndGet()
            val nh = if (wasNegative) negHitCount.incrementAndGet() else negHitCount.get()
            publishStats(h, missCount.get(), nh, staleHitCount.get())
            cachedBytes
        } else {
            val m = missCount.incrementAndGet()
            publishStats(hitCount.get(), m, negHitCount.get(), staleHitCount.get())
            null
        }
    }

    /**
     * Serve-stale fallback used only when upstreams fail during brief cellular/Wi-Fi handoffs.
     */
    fun getStale(key: String, queryPayload: ByteArray): ByteArray? {
        if (queryPayload.size < MIN_DNS_HEADER_BYTES) return null
        val now = System.currentTimeMillis()
        val staleBytes: ByteArray? = synchronized(lock) {
            val entry = map[key]
            if (entry != null && !entry.isNegative && now < entry.expiresAtMs + STALE_GRACE_MS) {
                entry.responseBytes.copyOf()
            } else {
                if (entry != null) map.remove(key)
                null
            }
        }
        if (staleBytes != null) {
            staleBytes[0] = queryPayload[0]
            staleBytes[1] = queryPayload[1]
            val sh = staleHitCount.incrementAndGet()
            publishStats(hitCount.get(), missCount.get(), negHitCount.get(), sh)
        }
        return staleBytes
    }

    fun put(key: String, responseBytes: ByteArray) {
        if (responseBytes.size < MIN_DNS_HEADER_BYTES) return
        val rcode = responseBytes[3].toInt() and 0x0F
        val anCount = readU16(responseBytes, 6)

        val isPositive = rcode == 0 && anCount > 0
        val isNegative = (rcode == 3) || (rcode == 0 && anCount == 0)
        if (!isPositive && !isNegative) return

        val ttlSeconds = if (isPositive) {
            parseMinAnswerTtl(responseBytes).coerceIn(MIN_TTL_SECONDS, MAX_TTL_SECONDS)
        } else {
            NEGATIVE_TTL_SECONDS
        }
        val expiresAt = System.currentTimeMillis() + (ttlSeconds * 1000L)
        val snapshot = responseBytes.copyOf()
        snapshot[0] = 0
        snapshot[1] = 0

        synchronized(lock) {
            map[key] = CacheEntry(snapshot, expiresAt, isNegative = isNegative)
        }
        publishStats(hitCount.get(), missCount.get(), negHitCount.get(), staleHitCount.get())
    }

    fun clear() {
        synchronized(lock) {
            map.clear()
        }
        hitCount.set(0L)
        missCount.set(0L)
        negHitCount.set(0L)
        staleHitCount.set(0L)
        _stats.value = DnsCacheStats()
    }

    private fun publishStats(hits: Long, misses: Long, negHits: Long, staleHits: Long) {
        val count = synchronized(lock) { map.size }
        _stats.value = DnsCacheStats(
            hits = hits,
            misses = misses,
            negativeHits = negHits,
            staleHits = staleHits,
            entries = count
        )
    }

    internal fun extractQType(packet: ByteArray): Int {
        if (packet.size < MIN_DNS_HEADER_BYTES) return 0
        val qdCount = readU16(packet, 4)
        if (qdCount <= 0) return 0
        val afterName = skipDnsName(packet, MIN_DNS_HEADER_BYTES) ?: return 0
        if (afterName + 4 > packet.size) return 0
        return readU16(packet, afterName)
    }

    internal fun parseMinAnswerTtl(packet: ByteArray): Long {
        if (packet.size < MIN_DNS_HEADER_BYTES) return DEFAULT_TTL_SECONDS
        val qdCount = readU16(packet, 4)
        val anCount = readU16(packet, 6)
        if (anCount <= 0) return DEFAULT_TTL_SECONDS

        var offset = MIN_DNS_HEADER_BYTES
        for (i in 0 until qdCount) {
            val next = skipDnsName(packet, offset) ?: return DEFAULT_TTL_SECONDS
            offset = next + 4
            if (offset > packet.size) return DEFAULT_TTL_SECONDS
        }

        var minTtl = Long.MAX_VALUE
        for (i in 0 until anCount) {
            val next = skipDnsName(packet, offset) ?: break
            offset = next
            if (offset + 10 > packet.size) break
            val ttl = readU32(packet, offset + 4)
            val rdLength = readU16(packet, offset + 8)
            if (ttl in 1L..minTtl) {
                minTtl = ttl
            }
            offset += 10 + rdLength
            if (offset > packet.size) break
        }
        return if (minTtl == Long.MAX_VALUE) DEFAULT_TTL_SECONDS else minTtl
    }

    private fun skipDnsName(packet: ByteArray, startOffset: Int): Int? {
        var offset = startOffset
        var jumps = 0
        while (offset < packet.size && jumps < MAX_COMPRESSION_JUMPS) {
            val len = packet[offset].toInt() and 0xFF
            if (len == 0) return offset + 1
            if ((len and 0xC0) == 0xC0) {
                return if (offset + 2 <= packet.size) offset + 2 else null
            }
            if ((len and 0xC0) != 0) return null
            offset += 1 + len
            jumps++
        }
        return null
    }

    private fun readU16(buf: ByteArray, offset: Int): Int {
        return ((buf[offset].toInt() and 0xFF) shl 8) or (buf[offset + 1].toInt() and 0xFF)
    }

    private fun readU32(buf: ByteArray, offset: Int): Long {
        return ((buf[offset].toLong() and 0xFFL) shl 24) or
            ((buf[offset + 1].toLong() and 0xFFL) shl 16) or
            ((buf[offset + 2].toLong() and 0xFFL) shl 8) or
            (buf[offset + 3].toLong() and 0xFFL)
    }
}
