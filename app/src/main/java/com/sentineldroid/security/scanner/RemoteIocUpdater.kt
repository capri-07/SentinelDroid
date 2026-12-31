package com.sentineldroid.security.scanner

import android.content.Context
import org.json.JSONObject
import java.io.File
import java.net.HttpURLConnection
import java.net.URL

data class IocUpdateResult(
    val success: Boolean,
    val ruleCount: Int,
    val version: Int,
    val message: String
)

/**
 * Fetches and caches remote IOC rules JSON (e.g. from GitHub raw URL) so new malware
 * signatures can be deployed instantly without rebuilding or reinstalling the APK.
 */
object RemoteIocUpdater {
    private const val FILE_NAME = "remote_ioc_rules.json"
    private const val MAX_RULES = 500
    private const val MAX_BODY_BYTES = 512 * 1024
    private const val CONNECT_TIMEOUT_MS = 8_000
    private const val READ_TIMEOUT_MS = 12_000

    fun getLocalFile(context: Context): File = File(context.filesDir, FILE_NAME)

    fun loadCachedRules(context: Context): Int {
        val file = getLocalFile(context)
        if (!file.exists()) return ApkFileScanner.activeRuleCount()
        return try {
            val parsed = parseRulesJson(file.readText(Charsets.UTF_8))
            if (parsed.first.isNotEmpty()) {
                ApkFileScanner.replaceRemoteIocRules(parsed.first)
            }
            ApkFileScanner.activeRuleCount()
        } catch (_: Exception) {
            ApkFileScanner.activeRuleCount()
        }
    }

    fun downloadAndInstall(context: Context, rawUrl: String): IocUpdateResult {
        val urlStr = rawUrl.trim()
        if (!urlStr.startsWith("https://")) {
            return IocUpdateResult(
                success = false,
                ruleCount = ApkFileScanner.activeRuleCount(),
                version = 0,
                message = "URL Remote IOC phải bắt đầu bằng https://"
            )
        }

        var conn: HttpURLConnection? = null
        return try {
            conn = (URL(urlStr).openConnection() as HttpURLConnection).apply {
                requestMethod = "GET"
                connectTimeout = CONNECT_TIMEOUT_MS
                readTimeout = READ_TIMEOUT_MS
                setRequestProperty("User-Agent", "SentinelDroid-Android/12.0")
                setRequestProperty("Accept", "application/json")
            }

            if (conn.responseCode !in 200..299) {
                return IocUpdateResult(
                    success = false,
                    ruleCount = ApkFileScanner.activeRuleCount(),
                    version = 0,
                    message = "Không tải được IOC JSON (HTTP ${conn.responseCode})"
                )
            }

            val body = conn.inputStream.bufferedReader(Charsets.UTF_8).use { reader ->
                val text = reader.readText()
                if (text.length > MAX_BODY_BYTES) {
                    throw IllegalArgumentException("File IOC vượt quá 512 KB")
                }
                text
            }

            val (rules, version) = parseRulesJson(body)
            if (rules.isEmpty()) {
                return IocUpdateResult(
                    success = false,
                    ruleCount = ApkFileScanner.activeRuleCount(),
                    version = version,
                    message = "File IOC JSON không có luật hợp lệ nào."
                )
            }

            val tmp = File(context.filesDir, "$FILE_NAME.tmp")
            val target = getLocalFile(context)
            tmp.writeText(body, Charsets.UTF_8)
            if (target.exists()) target.delete()
            tmp.renameTo(target)

            ApkFileScanner.replaceRemoteIocRules(rules)
            val total = ApkFileScanner.activeRuleCount()
            IocUpdateResult(
                success = true,
                ruleCount = total,
                version = version,
                message = "Đã nạp $total luật IOC (remote v$version, ${rules.size} luật mới/ghi đè)."
            )
        } catch (e: Exception) {
            IocUpdateResult(
                success = false,
                ruleCount = ApkFileScanner.activeRuleCount(),
                version = 0,
                message = "Lỗi cập nhật IOC: ${e.message ?: "lỗi mạng"}"
            )
        } finally {
            conn?.disconnect()
        }
    }

    private fun parseRulesJson(jsonText: String): Pair<List<Pair<String, String>>, Int> {
        val root = JSONObject(jsonText)
        val version = root.optInt("version", 1)
        val array = root.optJSONArray("rules") ?: return emptyList<Pair<String, String>>() to version
        val out = mutableListOf<Pair<String, String>>()
        val seen = mutableSetOf<String>()

        for (i in 0 until minOf(array.length(), MAX_RULES)) {
            val obj = array.optJSONObject(i) ?: continue
            val needle = obj.optString("needle", "").trim()
            val desc = obj.optString("desc", "").trim()
            if (needle.length in 3..120 && desc.isNotEmpty() && seen.add(needle)) {
                out.add(needle to desc)
            }
        }
        return out to version
    }
}
