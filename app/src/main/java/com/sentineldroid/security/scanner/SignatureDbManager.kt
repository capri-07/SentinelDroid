package com.sentineldroid.security.scanner

import android.content.Context
import java.io.File
import java.io.IOException
import java.net.HttpURLConnection
import java.net.URL

data class SignatureDbStats(
    val signatureCount: Int,
    val diskBytes: Long,
    val feedDomainBytes: Long,
    val iocRulesBytes: Long
) {
    fun totalOfflineBytes(): Long = diskBytes + feedDomainBytes + iocRulesBytes
}

/**
 * Offline malware hash signature manager backed by SentinelBloomFilter (O(k) lookup).
 * Supports exact EICAR test hashes out of the box plus user-supplied SHA-256/SHA-1/MD5
 * hash feeds (with HTTP 304 Not Modified caching so daily updates stay lightweight).
 */
object SignatureDbManager {
    private const val BLOOM_FILE = "sentinel_hashes.sntl"
    private const val DEFAULT_EXPECTED_HASHES = 250_000
    private const val CONNECT_TIMEOUT_MS = 10_000
    private const val READ_TIMEOUT_MS = 20_000
    private const val MAX_BLOOM_DOWNLOAD_BYTES = 32L * 1024L * 1024L

    // Standard harmless EICAR test file hashes (industry-standard AV self-test)
    private val builtInTestHashes = mapOf(
        "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f" to "EICAR-Test-File (SHA-256)",
        "3395856ce81f2b7382dee72602f798b642f14140" to "EICAR-Test-File (SHA-1)",
        "44d88612fea8a8f36de82e1278abb02f" to "EICAR-Test-File (MD5)"
    )

    @Volatile
    private var activeFilter: SentinelBloomFilter? = null

    private fun getBloomFile(context: Context): File = File(context.filesDir, BLOOM_FILE)

    fun loadCached(context: Context): Int {
        val loaded = SentinelBloomFilter.loadFrom(getBloomFile(context))
        if (loaded != null) {
            activeFilter = loaded
            return loaded.itemCount
        }
        val seed = SentinelBloomFilter.create(expectedInsertions = 1024, falsePositiveRate = 0.0001)
        for (h in builtInTestHashes.keys) seed.add(h)
        activeFilter = seed
        return seed.itemCount
    }

    fun lookup(md5: String, sha1: String, sha256: String): String? {
        val s256 = sha256.lowercase()
        val s1 = sha1.lowercase()
        val m5 = md5.lowercase()

        builtInTestHashes[s256]?.let { return it }
        builtInTestHashes[s1]?.let { return it }
        builtInTestHashes[m5]?.let { return it }

        val filter = activeFilter ?: return null
        if (filter.mightContain(s256)) return "Khớp chữ ký mã độc cục bộ (SHA-256 Bloom DB)"
        if (filter.mightContain(s1)) return "Khớp chữ ký mã độc cục bộ (SHA-1 Bloom DB)"
        if (filter.mightContain(m5)) return "Khớp chữ ký mã độc cục bộ (MD5 Bloom DB)"
        return null
    }

    fun importFromUrl(context: Context, feedUrl: String, lastModifiedHeader: String? = null): Pair<Boolean, String> {
        val urlStr = feedUrl.trim()
        if (!urlStr.startsWith("https://")) {
            return false to "URL Signature Feed phải bắt đầu bằng https://"
        }
        var conn: HttpURLConnection? = null
        return try {
            conn = (URL(urlStr).openConnection() as HttpURLConnection).apply {
                requestMethod = "GET"
                connectTimeout = CONNECT_TIMEOUT_MS
                readTimeout = READ_TIMEOUT_MS
                setRequestProperty("User-Agent", "SentinelDroid-Android/10.1")
                if (!lastModifiedHeader.isNullOrBlank()) {
                    setRequestProperty("If-Modified-Since", lastModifiedHeader)
                }
            }

            if (conn.responseCode == HttpURLConnection.HTTP_NOT_MODIFIED) {
                return true to "Cơ sở chữ ký đã mới nhất (HTTP 304)."
            }
            if (conn.responseCode !in 200..299) {
                return false to "Lỗi tải hash feed (HTTP ${conn.responseCode})."
            }

            val filter = SentinelBloomFilter.create(expectedInsertions = DEFAULT_EXPECTED_HASHES, falsePositiveRate = 0.001)
            for (h in builtInTestHashes.keys) filter.add(h)

            var imported = 0
            conn.inputStream.bufferedReader(Charsets.UTF_8).useLines { lines ->
                for (raw in lines) {
                    val clean = raw.substringBefore('#').trim().lowercase()
                    if (isHexHash(clean)) {
                        filter.add(clean)
                        imported++
                    }
                }
            }

            if (imported == 0) {
                return false to "Feed không chứa hash MD5/SHA-1/SHA-256 hợp lệ."
            }

            filter.saveTo(getBloomFile(context))
            activeFilter = filter
            true to "Đã nạp $imported hash vào Bloom DB (${filter.sizeBytes() / 1024} KB)."
        } catch (e: Exception) {
            false to "Lỗi cập nhật hash DB: ${e.message ?: "lỗi mạng"}"
        } finally {
            conn?.disconnect()
        }
    }

    const val DEFAULT_BLOOM_DB_URL =
        "https://github.com/capri-07/SentinelDroid/releases/download/threat-db-latest/sentinel_hashes.sntl"

    /**
     * Downloads a precompiled SNTL binary Bloom filter from GitHub Releases.
     * Enforces a 32 MB download cap and validates magic header & invariants atomically before swapping.
     */
    fun downloadBloomDb(context: Context, urlStr: String = DEFAULT_BLOOM_DB_URL): Pair<Boolean, String> {
        val cleanUrl = urlStr.trim()
        if (!cleanUrl.startsWith("https://")) {
            return false to "URL Bloom DB phải bắt đầu bằng https://"
        }
        var conn: HttpURLConnection? = null
        val tmp = File(context.filesDir, "$BLOOM_FILE.download")
        return try {
            conn = (URL(cleanUrl).openConnection() as HttpURLConnection).apply {
                requestMethod = "GET"
                instanceFollowRedirects = true
                connectTimeout = CONNECT_TIMEOUT_MS
                readTimeout = 30_000
                setRequestProperty("User-Agent", "SentinelDroid-Android/10.1")
            }
            if (conn.responseCode !in 200..299) {
                return false to "Chưa có bản DB trên Releases (HTTP ${conn.responseCode}). Chạy Action Update Threat DB trước."
            }

            val contentLen = conn.contentLengthLong
            if (contentLen > MAX_BLOOM_DOWNLOAD_BYTES) {
                return false to "File Bloom DB vượt quá giới hạn an toàn 32 MB."
            }

            conn.inputStream.use { input ->
                tmp.outputStream().buffered().use { output ->
                    val buf = ByteArray(16 * 1024)
                    var total = 0L
                    var read: Int
                    while (input.read(buf).also { read = it } != -1) {
                        total += read
                        if (total > MAX_BLOOM_DOWNLOAD_BYTES) {
                            throw IOException("File tải về vượt quá giới hạn 32 MB")
                        }
                        output.write(buf, 0, read)
                    }
                }
            }

            val loaded = SentinelBloomFilter.loadFrom(tmp)
            if (loaded == null) {
                tmp.delete()
                return false to "File tải về không đúng định dạng SNTL v1."
            }
            val target = getBloomFile(context)
            if (target.exists() && !target.delete()) {
                tmp.delete()
                return false to "Không thể thay thế file Bloom DB cũ."
            }
            if (!tmp.renameTo(target)) {
                tmp.copyTo(target, overwrite = true)
                tmp.delete()
            }
            activeFilter = loaded
            true to "Đã nạp Bloom DB: ${loaded.itemCount} hash (${target.length() / 1024} KB)."
        } catch (e: Exception) {
            tmp.delete()
            false to "Lỗi tải Bloom DB: ${e.message ?: "lỗi mạng"}"
        } finally {
            conn?.disconnect()
        }
    }

    fun getStorageStats(context: Context): SignatureDbStats {
        val dir = context.filesDir
        val sigFile = File(dir, BLOOM_FILE)
        val feedFile = File(dir, "threat_domains.txt")
        val iocFile = File(dir, "remote_ioc_rules.json")
        return SignatureDbStats(
            signatureCount = activeFilter?.itemCount ?: builtInTestHashes.size,
            diskBytes = if (sigFile.exists()) sigFile.length() else 0L,
            feedDomainBytes = if (feedFile.exists()) feedFile.length() else 0L,
            iocRulesBytes = if (iocFile.exists()) iocFile.length() else 0L
        )
    }

    private fun isHexHash(s: String): Boolean {
        if (s.length != 32 && s.length != 40 && s.length != 64) return false
        return s.all { it in '0'..'9' || it in 'a'..'f' }
    }
}
