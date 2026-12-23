package com.sentineldroid.security.scanner

import java.io.DataInputStream
import java.io.DataOutputStream
import java.io.File
import java.io.IOException
import java.security.MessageDigest
import kotlin.math.ceil
import kotlin.math.ln

/**
 * Self-contained probabilistic Bloom filter for O(k) offline malware hash lookups
 * (inspired by Hypatia's architecture, implemented in pure Kotlin with zero extra deps).
 *
 * Binary format (SNTL v1):
 * - Magic: 4 bytes ("SNTL")
 * - Version: Int (1)
 * - Bit count: Int
 * - Hash count (k): Int
 * - Item count: Int
 * - Bit array length: Int (bytes)
 * - Raw bit array bytes
 */
class SentinelBloomFilter private constructor(
    private val bitCount: Int,
    private val hashCount: Int,
    private val bits: ByteArray,
    var itemCount: Int = 0
) {
    fun add(value: String) {
        val normalized = value.trim().lowercase()
        if (normalized.isEmpty()) return
        val (h1, h2) = hashPair(normalized)
        for (i in 0 until hashCount) {
            val combined = h1 + i.toLong() * h2
            val idx = ((combined % bitCount) + bitCount) % bitCount
            val byteIdx = (idx ushr 3).toInt()
            val bitMask = (1 shl (idx.toInt() and 7))
            bits[byteIdx] = (bits[byteIdx].toInt() or bitMask).toByte()
        }
        itemCount++
    }

    fun mightContain(value: String): Boolean {
        val normalized = value.trim().lowercase()
        if (normalized.isEmpty()) return false
        val (h1, h2) = hashPair(normalized)
        for (i in 0 until hashCount) {
            val combined = h1 + i.toLong() * h2
            val idx = ((combined % bitCount) + bitCount) % bitCount
            val byteIdx = (idx ushr 3).toInt()
            val bitMask = (1 shl (idx.toInt() and 7))
            if ((bits[byteIdx].toInt() and bitMask) == 0) {
                return false
            }
        }
        return true
    }

    fun sizeBytes(): Int = bits.size

    fun saveTo(file: File) {
        val tmp = File(file.parentFile, "${file.name}.tmp")
        DataOutputStream(tmp.outputStream().buffered()).use { out ->
            out.write(MAGIC)
            out.writeInt(FORMAT_VERSION)
            out.writeInt(bitCount)
            out.writeInt(hashCount)
            out.writeInt(itemCount)
            out.writeInt(bits.size)
            out.write(bits)
        }
        if (file.exists() && !file.delete()) {
            tmp.delete()
            throw IOException("Không thể ghi đè file Bloom DB: ${file.name}")
        }
        if (!tmp.renameTo(file)) {
            tmp.copyTo(file, overwrite = true)
            tmp.delete()
        }
    }

    private fun hashPair(input: String): Pair<Long, Long> {
        val md = sha256ThreadLocal.get() ?: MessageDigest.getInstance("SHA-256")
        md.reset()
        val digest = md.digest(input.toByteArray(Charsets.UTF_8))
        var h1 = 0L
        var h2 = 0L
        for (i in 0 until 8) {
            h1 = (h1 shl 8) or (digest[i].toLong() and 0xFFL)
            h2 = (h2 shl 8) or (digest[i + 8].toLong() and 0xFFL)
        }
        val cleanH1 = h1 and Long.MAX_VALUE
        val cleanH2 = (h2 and Long.MAX_VALUE) or 1L
        return cleanH1 to cleanH2
    }

    companion object {
        private val MAGIC = byteArrayOf('S'.code.toByte(), 'N'.code.toByte(), 'T'.code.toByte(), 'L'.code.toByte())
        private const val FORMAT_VERSION = 1
        private const val MAX_BIT_COUNT = 64 * 1024 * 1024
        private const val MAX_BYTE_LEN = 32 * 1024 * 1024
        private const val MAX_HASH_COUNT = 32

        private val sha256ThreadLocal = ThreadLocal.withInitial {
            MessageDigest.getInstance("SHA-256")
        }

        fun create(expectedInsertions: Int, falsePositiveRate: Double = 0.001): SentinelBloomFilter {
            val n = expectedInsertions.coerceAtLeast(100)
            val p = falsePositiveRate.coerceIn(0.00001, 0.1)
            val m = ceil((-n * ln(p)) / (ln(2.0) * ln(2.0))).toInt().coerceIn(1024, MAX_BIT_COUNT)
            val k = ceil((m.toDouble() / n) * ln(2.0)).toInt().coerceIn(2, 16)
            val byteLen = (m + 7) / 8
            return SentinelBloomFilter(bitCount = byteLen * 8, hashCount = k, bits = ByteArray(byteLen))
        }

        fun loadFrom(file: File): SentinelBloomFilter? {
            if (!file.exists()) return null
            return try {
                DataInputStream(file.inputStream().buffered()).use { input ->
                    val magic = ByteArray(4)
                    input.readFully(magic)
                    if (!magic.contentEquals(MAGIC)) return null
                    val version = input.readInt()
                    if (version != FORMAT_VERSION) return null
                    val bitCount = input.readInt()
                    val hashCount = input.readInt()
                    val itemCount = input.readInt()
                    val byteLen = input.readInt()

                    // Strict header invariant checks prevent OOB/OOM on corrupted or crafted SNTL files
                    if (bitCount <= 0 || bitCount > MAX_BIT_COUNT) return null
                    if (hashCount !in 1..MAX_HASH_COUNT) return null
                    if (itemCount < 0) return null
                    val expectedByteLen = (bitCount.toLong() + 7L) / 8L
                    if (byteLen <= 0 || byteLen > MAX_BYTE_LEN || byteLen.toLong() != expectedByteLen) return null

                    val bits = ByteArray(byteLen)
                    input.readFully(bits)
                    SentinelBloomFilter(bitCount, hashCount, bits, itemCount)
                }
            } catch (_: Exception) {
                null
            }
        }
    }
}
