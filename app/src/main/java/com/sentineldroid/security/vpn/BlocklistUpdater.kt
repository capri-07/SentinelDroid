package com.sentineldroid.security.vpn

import android.content.Context
import java.io.BufferedReader
import java.io.File
import java.io.InputStreamReader
import java.net.HttpURLConnection
import java.net.URL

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
    private const val MAX_DOMAINS = 250_000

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

    private val domainRegex = Regex("^[a-z0-9.-]+\\.[a-z]{2,}$")

    fun getLocalFile(context: Context): File = File(context.filesDir, FILE_NAME)

    fun loadCachedDomains(context: Context): Int {
        val file = getLocalFile(context)
        if (!file.exists()) return 0
        val loaded = HashSet<String>(minOf(65536, (file.length() / 22).toInt().coerceAtLeast(128)))
        return try {
            file.bufferedReader().useLines { lines ->
                for (line in lines) {
                    val d = line.trim().lowercase()
                    if (d.isNotEmpty() && loaded.size < MAX_DOMAINS) {
                        loaded.add(d)
                    }
                }
            }
            ThreatBlocklist.replaceExternalDomains(loaded)
            loaded.size
        } catch (_: Exception) {
            0
        }
    }

    fun downloadAndInstall(context: Context, feeds: List<ThreatFeed> = AVAILABLE_FEEDS): FeedUpdateResult {
        val collected = HashSet<String>(32768)
        var succeededFeeds = 0
        val errors = mutableListOf<String>()

        for (feed in feeds) {
            if (collected.size >= MAX_DOMAINS) break
            var conn: HttpURLConnection? = null
            try {
                conn = (URL(feed.url).openConnection() as HttpURLConnection).apply {
                    requestMethod = "GET"
                    connectTimeout = 10_000
                    readTimeout = 20_000
                    setRequestProperty("User-Agent", "SentinelDroid-Android/10.1")
                }
                if (conn.responseCode !in 200..299) {
                    errors.add("${feed.name}: HTTP ${conn.responseCode}")
                    continue
                }
                BufferedReader(InputStreamReader(conn.inputStream)).use { reader ->
                    var line: String?
                    while (reader.readLine().also { line = it } != null && collected.size < MAX_DOMAINS) {
                        val parsed = extractDomainFromLine(line ?: continue) ?: continue
                        collected.add(parsed)
                    }
                }
                succeededFeeds++
            } catch (e: Exception) {
                errors.add("${feed.name}: ${e.message ?: "lỗi mạng"}")
            } finally {
                conn?.disconnect()
            }
        }

        if (collected.isEmpty()) {
            return FeedUpdateResult(
                success = false,
                domainCount = ThreatBlocklist.externalDomainCount(),
                message = "Không tải được feed nào (${errors.joinToString("; ")})"
            )
        }

        val tmp = File(context.filesDir, "$FILE_NAME.tmp")
        return try {
            val target = getLocalFile(context)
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
                    domainCount = ThreatBlocklist.externalDomainCount(),
                    message = "Không thể ghi đè file threat feed cũ."
                )
            }
            if (!tmp.renameTo(target)) {
                tmp.copyTo(target, overwrite = true)
                tmp.delete()
            }
            ThreatBlocklist.replaceExternalDomains(collected)

            val note = if (errors.isEmpty()) {
                "Đã nạp ${collected.size} domain từ $succeededFeeds nguồn."
            } else {
                "Đã nạp ${collected.size} domain ($succeededFeeds/${feeds.size} nguồn OK)."
            }
            FeedUpdateResult(success = true, domainCount = collected.size, message = note)
        } catch (e: Exception) {
            tmp.delete()
            FeedUpdateResult(
                success = false,
                domainCount = ThreatBlocklist.externalDomainCount(),
                message = "Lỗi lưu file: ${e.message}"
            )
        }
    }

    private fun extractDomainFromLine(raw: String): String? {
        var line = raw.substringBefore('#').trim().lowercase()
        if (line.isEmpty()) return null
        if (line.startsWith("0.0.0.0 ") || line.startsWith("127.0.0.1 ") ||
            line.startsWith("0.0.0.0\t") || line.startsWith("127.0.0.1\t")
        ) {
            line = line.split(Regex("\\s+")).getOrNull(1)?.trim() ?: return null
        }
        line = line.trimEnd('.')
        if (line == "localhost" || line == "local" || line.length < 4 || line.length > 253) return null
        if (!domainRegex.matches(line)) return null
        return line
    }
}
