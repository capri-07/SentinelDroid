package com.sentineldroid.security.vpn

import android.content.Context
import java.io.BufferedReader
import java.io.File
import java.io.InputStreamReader
import java.net.HttpURLConnection
import java.net.URL
import java.util.concurrent.Callable
import java.util.concurrent.Executors
import java.util.zip.GZIPInputStream

data class ThreatFeed(
    val id: String,
    val name: String,
    val url: String,
    val description: String
)

data class FeedUpdateResult(
    val success: Boolean,
    val domainCount: Int,
    val message: String
)

object BlocklistUpdater {
    private const val FILE_NAME = "threat_domains.txt"
    private const val AD_FILE_NAME = "adblock_domains.txt"
    private const val MAX_DOMAINS = 260_000
    private const val MAX_AD_DOMAINS = 280_000

    val AVAILABLE_FEEDS = listOf(
        ThreatFeed(
            id = "urlhaus",
            name = "URLhaus Malware (abuse.ch)",
            url = "https://urlhaus.abuse.ch/downloads/hostfile/",
            description = "Domain phát tán mã độc đang hoạt động"
        ),
        ThreatFeed(
            id = "phishing_army",
            name = "Phishing Army",
            url = "https://phishing.army/download/phishing_army_blocklist.txt",
            description = "Domain giả mạo / lừa đảo đang hoạt động"
        ),
        ThreatFeed(
            id = "stevenblack",
            name = "StevenBlack Hosts",
            url = "https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts",
            description = "Danh sách tổng hợp adware và malware"
        )
    )

    val BASE_ADBLOCK_FEEDS = listOf(
        ThreatFeed(
            id = "oisd_small",
            name = "OISD Small (AdBlock)",
            url = "https://small.oisd.nl/domainswild2",
            description = "Bộ lọc quảng cáo & tracker gọn nhẹ, ít vỡ trang"
        ),
        ThreatFeed(
            id = "adguard_dns",
            name = "AdGuard DNS Filter",
            url = "https://adguardteam.github.io/AdGuardSDNSFilter/Filters/filter.txt",
            description = "Chặn quảng cáo web di động & in-app chuyên sâu"
        )
    )

    val STRICT_ADBLOCK_EXTRA_FEEDS = listOf(
        ThreatFeed(
            id = "hagezi_light",
            name = "HaGeZi Multi Light",
            url = "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/domains/light.txt",
            description = "Chặn quảng cáo, OEM telemetry & scam di động"
        )
    )

    val ADBLOCK_FEEDS = BASE_ADBLOCK_FEEDS + STRICT_ADBLOCK_EXTRA_FEEDS

    private val domainRegex = Regex("^[a-z0-9.-]+\\.[a-z]{2,}$")

    fun getLocalFile(context: Context): File = File(context.filesDir, FILE_NAME)
    fun getLocalAdFile(context: Context): File = File(context.filesDir, AD_FILE_NAME)

    fun loadCachedDomains(context: Context): Int {
        return loadFromFile(
            file = getLocalFile(context),
            maxEntries = MAX_DOMAINS,
            onLoaded = { ThreatBlocklist.replaceExternalDomains(it) }
        )
    }

    fun loadCachedAdDomains(context: Context): Int {
        return loadFromFile(
            file = getLocalAdFile(context),
            maxEntries = MAX_AD_DOMAINS,
            onLoaded = { ThreatBlocklist.replaceExternalAdDomains(it) }
        )
    }

    fun downloadAndInstall(context: Context, feeds: List<ThreatFeed> = AVAILABLE_FEEDS): FeedUpdateResult {
        return downloadFeedsToFile(
            context = context,
            feeds = feeds,
            fileName = FILE_NAME,
            maxEntries = MAX_DOMAINS,
            currentCount = { ThreatBlocklist.externalDomainCount() },
            onInstalled = {
                ThreatBlocklist.replaceExternalDomains(it)
                DnsCache.clear()
            },
            label = "threat feed"
        )
    }

    fun downloadAndInstallAdBlock(
        context: Context,
        strictMode: Boolean = true,
        feeds: List<ThreatFeed>? = null
    ): FeedUpdateResult {
        val targetFeeds = feeds ?: if (strictMode) ADBLOCK_FEEDS else BASE_ADBLOCK_FEEDS
        return downloadFeedsToFile(
            context = context,
            feeds = targetFeeds,
            fileName = AD_FILE_NAME,
            maxEntries = MAX_AD_DOMAINS,
            currentCount = { ThreatBlocklist.externalAdDomainCount() },
            onInstalled = {
                ThreatBlocklist.replaceExternalAdDomains(it)
                DnsCache.clear()
            },
            label = "AdBlock feed"
        )
    }

    private fun loadFromFile(
        file: File,
        maxEntries: Int,
        onLoaded: (Set<String>) -> Unit
    ): Int {
        if (!file.exists()) return 0
        val loaded = HashSet<String>(minOf(65536, (file.length() / 22).toInt().coerceAtLeast(128)))
        return try {
            file.bufferedReader().useLines { lines ->
                for (line in lines) {
                    val d = line.trim().lowercase()
                    if (d.isNotEmpty() && loaded.size < maxEntries) {
                        loaded.add(d)
                    }
                }
            }
            onLoaded(loaded)
            loaded.size
        } catch (_: Exception) {
            0
        }
    }

    private fun fetchSingleFeed(feed: ThreatFeed, perFeedCap: Int): Pair<Set<String>, String?> {
        var conn: HttpURLConnection? = null
        return try {
            conn = (URL(feed.url).openConnection() as HttpURLConnection).apply {
                requestMethod = "GET"
                instanceFollowRedirects = true
                connectTimeout = 10_000
                readTimeout = 25_000
                setRequestProperty("User-Agent", "SentinelDroid-Android/12.0")
                setRequestProperty("Accept-Encoding", "gzip")
            }
            val code = conn.responseCode
            if (code !in 200..299) {
                return emptySet<String>() to "${feed.name}: HTTP $code"
            }
            val rawStream = conn.inputStream
            val isGzip = conn.contentEncoding?.contains("gzip", ignoreCase = true) == true
            val stream = if (isGzip) GZIPInputStream(rawStream) else rawStream
            val result = HashSet<String>(16384)
            BufferedReader(InputStreamReader(stream, Charsets.UTF_8)).use { reader ->
                var line: String?
                while (reader.readLine().also { line = it } != null && result.size < perFeedCap) {
                    val parsed = extractDomainFromLine(line ?: continue) ?: continue
                    result.add(parsed)
                }
            }
            result to null
        } catch (e: Exception) {
            emptySet<String>() to "${feed.name}: ${e.message ?: "lỗi mạng"}"
        } finally {
            conn?.disconnect()
        }
    }

    private fun downloadFeedsToFile(
        context: Context,
        feeds: List<ThreatFeed>,
        fileName: String,
        maxEntries: Int,
        currentCount: () -> Int,
        onInstalled: (Set<String>) -> Unit,
        label: String
    ): FeedUpdateResult {
        val collected = HashSet<String>(32768)
        var succeededFeeds = 0
        val errors = mutableListOf<String>()

        val pool = Executors.newFixedThreadPool(minOf(3, feeds.size.coerceAtLeast(1)))
        try {
            val tasks = feeds.map { feed ->
                Callable { fetchSingleFeed(feed, maxEntries) }
            }
            val futures = pool.invokeAll(tasks)
            for (future in futures) {
                try {
                    val (domains, err) = future.get()
                    if (err != null) {
                        errors.add(err)
                    } else {
                        succeededFeeds++
                        for (d in domains) {
                            if (collected.size >= maxEntries) break
                            collected.add(d)
                        }
                    }
                } catch (e: Exception) {
                    errors.add(e.message ?: "lỗi tải song song")
                }
            }
        } finally {
            pool.shutdownNow()
        }

        if (collected.isEmpty()) {
            return FeedUpdateResult(
                success = false,
                domainCount = currentCount(),
                message = "Không tải được $label (${errors.joinToString("; ")})"
            )
        }

        val tmp = File(context.filesDir, "$fileName.tmp")
        return try {
            val target = File(context.filesDir, fileName)
            tmp.bufferedWriter().use { writer ->
                for (d in collected) {
                    writer.write(d)
                    writer.newLine()
                }
            }
            if (target.exists() && !target.delete()) {
                tmp.delete()
                return FeedUpdateResult(
                    success = false,
                    domainCount = currentCount(),
                    message = "Không thể ghi đè file $label cũ."
                )
            }
            if (!tmp.renameTo(target)) {
                tmp.copyTo(target, overwrite = true)
                tmp.delete()
            }
            onInstalled(collected)

            val note = if (errors.isEmpty()) {
                "Đã nạp ${collected.size} domain từ $succeededFeeds nguồn (GZIP song song)."
            } else {
                "Đã nạp ${collected.size} domain ($succeededFeeds/${feeds.size} nguồn OK)."
            }
            FeedUpdateResult(success = true, domainCount = collected.size, message = note)
        } catch (e: Exception) {
            tmp.delete()
            FeedUpdateResult(
                success = false,
                domainCount = currentCount(),
                message = "Lỗi lưu file: ${e.message}"
            )
        }
    }

    internal fun extractDomainFromLine(raw: String): String? {
        var line = raw.trim().lowercase()
        if (line.isEmpty()) return null
        if (line.startsWith("#") || line.startsWith("!") || line.startsWith("[") || line.startsWith("@@")) {
            return null
        }
        line = line.substringBefore('#').trim()
        if (line.isEmpty()) return null

        if (line.startsWith("||")) {
            val rule = line.removePrefix("||")
            val caretIdx = rule.indexOf('^')
            if (caretIdx <= 0) return null
            val candidate = rule.substring(0, caretIdx).trim()
            if (candidate.contains('/') || candidate.contains('*') || candidate.contains('$')) return null
            line = candidate
        } else {
            if (line.startsWith("0.0.0.0 ") || line.startsWith("127.0.0.1 ") ||
                line.startsWith("0.0.0.0\t") || line.startsWith("127.0.0.1\t")
            ) {
                line = line.split(Regex("\\s+")).getOrNull(1)?.trim() ?: return null
            }
            if (line.startsWith("*.")) {
                line = line.removePrefix("*.")
            }
        }

        line = line.trimEnd('.')
        if (line == "localhost" || line == "local" || line.length < 4 || line.length > 253) return null
        if (!domainRegex.matches(line)) return null
        return line
    }
}
