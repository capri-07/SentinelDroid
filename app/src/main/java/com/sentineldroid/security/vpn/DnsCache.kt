package com.sentineldroid.security.vpn

import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import java.util.LinkedHashMap
import java.util.concurrent.atomic.AtomicLong

data class DnsCacheStats(
    val hits: Long = 0L,
    val misses: Long = 0L,
    val entries: Int = 0
) {
    fun hitRatePercent(): Int {
        val total = hits + misses
        return if (total <= 0L) 0 else ((hits * 100L) / total).toInt()
    }
}

/**
 * Thread-safe LRU, TTL-aware DNS wire-format response cache.
 * Cuts repeated DoH TLS round-trips and battery usage by serving repeated
 * lookups in memory while respecting bounded DNS TTLs (30s..300s).
 */
object DnsCache {
    private const val MAX_ENTRIES = 512
    private const val MIN_TTL_SECONDS = 30L
    private const val MAX_TTL_SECONDS = 300L
    private const val DEFAULT_TTL_SECONDS = 60L
    private const val MIN_DNS_HEADER_BYTES = 12
    private const val MAX_COMPRESSION_JUMPS = 32

    private data class CacheEntry(
        val responseBytes: ByteArray,
        val expiresAtMs: Long
    )

    private val lock = Any()
    private val map = object : LinkedHashMap<String, CacheEntry>(MAX_ENTRIES, 0.75f, true) {
        override fun removeEldestEntry(eldest: MutableMap.MutableEntry<String, CacheEntry>?): Boolean {
            return size > MAX_ENTRIES
        }
    }

    private val hitCount = AtomicLong(0L)
    private val missCount = AtomicLong(0L)
    private val _stats = MutableStateFlow(DnsCacheStats())
    val stats: StateFlow<DnsCacheStats> = _stats.asStateFlow()

    /**
     * Builds a stable cache key from normalized domain + DNS QTYPE (e.g. A=1, AAAA=28).
     */
    fun buildKey(domain: String, queryPayload: ByteArray): String {
        val qtype = extractQType(queryPayload)
        return "${domain.lowercase().trimEnd('.')}|$qtype"
    }

    /**
     * Returns a copy of the cached DNS response with the caller's 2-byte Transaction ID
     * restored, or null on miss/expiration.
     */
    fun get(key: String, queryPayload: ByteArray): ByteArray? {
        if (queryPayload.size < MIN_DNS_HEADER_BYTES) return null
        val now = System.currentTimeMillis()
        val cachedBytes: ByteArray? = synchronized(lock) {
            val entry = map[key]
            if (entry == null) {
                null
            } else if (now >= entry.expiresAtMs) {
                map.remove(key)
                null
            } else {
                entry.responseBytes.copyOf()
            }
        }
        return if (cachedBytes != null) {
            cachedBytes[0] = queryPayload[0]
            cachedBytes[1] = queryPayload[1]
            val h = hitCount.incrementAndGet()
            publishStats(h, missCount.get())
            cachedBytes
        } else {
            val m = missCount.incrementAndGet()
            publishStats(hitCount.get(), m)
            null
        }
    }

    /**
     * Caches a valid DNS wire-format response (only NOERROR responses with answers).
     */
    fun put(key: String, responseBytes: ByteArray) {
        if (responseBytes.size < MIN_DNS_HEADER_BYTES) return
        val rcode = responseBytes[3].toInt() and 0x0F
        val anCount = readU16(responseBytes, 6)
        // Only cache NOERROR responses containing at least one answer record
        if (rcode != 0 || anCount <= 0) return

        val ttlSeconds = parseMinAnswerTtl(responseBytes).coerceIn(MIN_TTL_SECONDS, MAX_TTL_SECONDS)
        val expiresAt = System.currentTimeMillis() + (ttlSeconds * 1000L)
        val snapshot = responseBytes.copyOf()
        snapshot[0] = 0
        snapshot[1] = 0

        synchronized(lock) {
            map[key] = CacheEntry(snapshot, expiresAt)
        }
        publishStats(hitCount.get(), missCount.get())
    }

    fun clear() {
        synchronized(lock) {
            map.clear()
        }
        hitCount.set(0L)
        missCount.set(0L)
        _stats.value = DnsCacheStats()
    }

    private fun publishStats(hits: Long, misses: Long) {
        val count = synchronized(lock) { map.size }
        _stats.value = DnsCacheStats(hits = hits, misses = misses, entries = count)
    }

    /**
     * Extracts QTYPE from the first question section of a DNS packet (RFC 1035).
     */
    internal fun extractQType(packet: ByteArray): Int {
        if (packet.size < MIN_DNS_HEADER_BYTES) return 0
        val qdCount = readU16(packet, 4)
        if (qdCount <= 0) return 0
        val afterName = skipDnsName(packet, MIN_DNS_HEADER_BYTES) ?: return 0
        if (afterName + 4 > packet.size) return 0
        return readU16(packet, afterName)
    }

    /**
     * Safely parses the minimum TTL across answer records in a DNS response.
     * Falls back to DEFAULT_TTL_SECONDS if the packet is truncated or malformed.
     */
    internal fun parseMinAnswerTtl(packet: ByteArray): Long {
        if (packet.size < MIN_DNS_HEADER_BYTES) return DEFAULT_TTL_SECONDS
        val qdCount = readU16(packet, 4)
        val anCount = readU16(packet, 6)
        if (anCount <= 0) return DEFAULT_TTL_SECONDS

        var offset = MIN_DNS_HEADER_BYTES
        for (i in 0 until qdCount) {
            val next = skipDnsName(packet, offset) ?: return DEFAULT_TTL_SECONDS
            offset = next + 4 // QTYPE (2) + QCLASS (2)
            if (offset > packet.size) return DEFAULT_TTL_SECONDS
        }

        var minTtl = Long.MAX_VALUE
        for (i in 0 until anCount) {
            val next = skipDnsName(packet, offset) ?: break
            offset = next
            // TYPE(2) + CLASS(2) + TTL(4) + RDLENGTH(2) = 10 bytes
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

    /**
     * Advances past a DNS wire-format domain name, protecting against compression pointer loops.
     */
    private fun skipDnsName(packet: ByteArray, startOffset: Int): Int? {
        var offset = startOffset
        var jumps = 0
        while (offset < packet.size && jumps < MAX_COMPRESSION_JUMPS) {
            val len = packet[offset].toInt() and 0xFF
            if (len == 0) {
                return offset + 1
            }
            if ((len and 0xC0) == 0xC0) {
                // Compression pointer consumes 2 bytes in the current stream
                return if (offset + 2 <= packet.size) offset + 2 else null
            }
            if ((len and 0xC0) != 0) {
                // Reserved label type
                return null
            }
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
