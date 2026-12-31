package com.sentineldroid.security.updater

import android.content.Context
import android.content.Intent
import android.net.Uri
import android.os.Build
import android.provider.Settings
import androidx.core.content.FileProvider
import org.json.JSONObject
import java.io.File
import java.io.IOException
import java.net.HttpURLConnection
import java.net.URL
import java.security.MessageDigest

data class UpdateInfo(
    val currentVersion: String,
    val latestVersion: String,
    val isUpdateAvailable: Boolean,
    val mandatory: Boolean = true,
    val apkUrl: String?,
    val apkSizeBytes: Long,
    val sha256Url: String?,
    val releaseNotes: String,
    val releasePageUrl: String
)

/**
 * Self-contained mandatory-capable OTA updater for SentinelDroid.
 *
 * Dual-source resilient resolution:
 * 1. Primary: raw.githubusercontent.com/capri-07/SentinelDroid/main/version.json
 *    (global CDN, zero 60 req/hr GitHub API rate-limit, supports mandatory flag)
 * 2. Fallback / Cross-check: GitHub Releases API (/releases/latest) so pushing any v* tag
 *    immediately triggers updates for all users even if version.json is behind.
 */
object AppUpdater {
    private const val MANIFEST_URL = "https://raw.githubusercontent.com/capri-07/SentinelDroid/main/version.json"
    private const val LATEST_RELEASE_API = "https://api.github.com/repos/capri-07/SentinelDroid/releases/latest"
    private const val RELEASES_PAGE = "https://github.com/capri-07/SentinelDroid/releases/latest"
    private const val PENDING_CACHE_FILE = "pending_app_update.json"
    private const val MAX_APK_BYTES = 150L * 1024L * 1024L
    private const val CONNECT_TIMEOUT_MS = 10_000
    private const val READ_TIMEOUT_MS = 25_000
    private const val USER_AGENT = "SentinelDroid-Updater/12.2"
    const val RESUME_CHECK_COOLDOWN_MS = 2L * 60L * 1000L // 2 minutes between foreground resumes

    fun checkLatest(currentVersion: String): Result<UpdateInfo> {
        val manifestResult = checkManifest(currentVersion)
        val manifestInfo = manifestResult.getOrNull()

        // If manifest already confirms a newer version with a valid HTTPS APK URL, return immediately
        if (manifestInfo != null && manifestInfo.isUpdateAvailable) {
            return Result.success(manifestInfo)
        }

        // Cross-check GitHub Releases API in case a newer v* tag was published directly
        val releaseResult = checkGithubReleaseApi(currentVersion)
        val releaseInfo = releaseResult.getOrNull()
        if (releaseInfo != null) {
            if (manifestInfo == null) return Result.success(releaseInfo)
            return if (isNewerVersion(releaseInfo.latestVersion, manifestInfo.latestVersion)) {
                Result.success(releaseInfo)
            } else {
                Result.success(manifestInfo)
            }
        }

        if (manifestInfo != null) {
            return Result.success(manifestInfo)
        }
        return releaseResult.exceptionOrNull()?.let { Result.failure(it) }
            ?: manifestResult
    }

    private fun checkManifest(currentVersion: String): Result<UpdateInfo> {
        var conn: HttpURLConnection? = null
        return try {
            val cacheBuster = System.currentTimeMillis() / 60_000L
            conn = (URL("$MANIFEST_URL?t=$cacheBuster").openConnection() as HttpURLConnection).apply {
                requestMethod = "GET"
                useCaches = false
                connectTimeout = CONNECT_TIMEOUT_MS
                readTimeout = READ_TIMEOUT_MS
                setRequestProperty("Cache-Control", "no-cache")
                setRequestProperty("User-Agent", USER_AGENT)
            }
            if (conn.responseCode !in 200..299) {
                return Result.failure(IOException("Manifest HTTP ${conn.responseCode}"))
            }
            val body = conn.inputStream.bufferedReader(Charsets.UTF_8).use { it.readText() }
            val info = parseManifestJson(body, currentVersion)
                ?: return Result.failure(IOException("version.json không hợp lệ."))
            Result.success(info)
        } catch (e: Exception) {
            Result.failure(e)
        } finally {
            conn?.disconnect()
        }
    }

    internal fun parseManifestJson(body: String, currentVersion: String): UpdateInfo? {
        return try {
            val json = JSONObject(body)
            val latestVer = json.optString("version", "").trim().removePrefix("v").removePrefix("V")
            if (latestVer.isEmpty()) return null
            val apkUrl = json.optString("apkUrl", "").trim().takeIf { it.startsWith("https://") }
            val shaUrl = json.optString("sha256Url", "").trim().takeIf { it.startsWith("https://") }
            val apkSize = json.optLong("apkSizeBytes", 0L)
            val mandatory = json.optBoolean("mandatory", true)
            val notes = json.optString("releaseNotes", "").trim()
            val pageUrl = json.optString("releasePageUrl", RELEASES_PAGE).ifBlank { RELEASES_PAGE }
            val hasUpdate = isNewerVersion(latestVer, currentVersion) && apkUrl != null
            UpdateInfo(
                currentVersion = currentVersion,
                latestVersion = latestVer,
                isUpdateAvailable = hasUpdate,
                mandatory = mandatory,
                apkUrl = apkUrl,
                apkSizeBytes = apkSize,
                sha256Url = shaUrl,
                releaseNotes = notes,
                releasePageUrl = pageUrl
            )
        } catch (_: Exception) {
            null
        }
    }

    private fun checkGithubReleaseApi(currentVersion: String): Result<UpdateInfo> {
        var conn: HttpURLConnection? = null
        return try {
            conn = (URL(LATEST_RELEASE_API).openConnection() as HttpURLConnection).apply {
                requestMethod = "GET"
                useCaches = false
                connectTimeout = CONNECT_TIMEOUT_MS
                readTimeout = READ_TIMEOUT_MS
                setRequestProperty("Accept", "application/vnd.github+json")
                setRequestProperty("Cache-Control", "no-cache")
                setRequestProperty("User-Agent", USER_AGENT)
            }
            if (conn.responseCode == 404) {
                return Result.failure(IOException("Chưa có bản Release nào trên GitHub."))
            }
            if (conn.responseCode !in 200..299) {
                return Result.failure(IOException("GitHub API trả về HTTP ${conn.responseCode}"))
            }
            val body = conn.inputStream.bufferedReader(Charsets.UTF_8).use { it.readText() }
            val json = JSONObject(body)
            val rawTag = json.optString("tag_name", "").trim()
            val latestVer = rawTag.removePrefix("v").removePrefix("V").trim()
            if (latestVer.isEmpty()) {
                return Result.failure(IOException("Release không có tag_name hợp lệ."))
            }

            var apkUrl: String? = null
            var apkSize = 0L
            var shaUrl: String? = null
            val assets = json.optJSONArray("assets")
            if (assets != null) {
                for (i in 0 until assets.length()) {
                    val asset = assets.optJSONObject(i) ?: continue
                    val name = asset.optString("name", "").lowercase()
                    val url = asset.optString("browser_download_url", "").trim()
                    if (!url.startsWith("https://")) continue
                    if (name.endsWith(".apk") && apkUrl == null) {
                        apkUrl = url
                        apkSize = asset.optLong("size", 0L)
                    } else if (name.endsWith(".sha256") && shaUrl == null) {
                        shaUrl = url
                    }
                }
            }

            val notes = json.optString("body", "").trim()
            val htmlUrl = json.optString("html_url", RELEASES_PAGE).ifBlank { RELEASES_PAGE }
            val hasUpdate = isNewerVersion(latestVer, currentVersion) && apkUrl != null

            Result.success(
                UpdateInfo(
                    currentVersion = currentVersion,
                    latestVersion = latestVer,
                    isUpdateAvailable = hasUpdate,
                    mandatory = true,
                    apkUrl = apkUrl,
                    apkSizeBytes = apkSize,
                    sha256Url = shaUrl,
                    releaseNotes = notes,
                    releasePageUrl = htmlUrl
                )
            )
        } catch (e: Exception) {
            Result.failure(e)
        } finally {
            conn?.disconnect()
        }
    }

    /**
     * Persists a detected newer update locally so even under spotty network on next launch,
     * the mandatory update prompt remains enforced until the user upgrades.
     */
    fun savePendingUpdate(context: Context, info: UpdateInfo) {
        if (!info.isUpdateAvailable || info.apkUrl == null) {
            clearPendingUpdate(context)
            return
        }
        try {
            val obj = JSONObject().apply {
                put("version", info.latestVersion)
                put("mandatory", info.mandatory)
                put("apkUrl", info.apkUrl)
                put("apkSizeBytes", info.apkSizeBytes)
                put("sha256Url", info.sha256Url ?: "")
                put("releaseNotes", info.releaseNotes)
                put("releasePageUrl", info.releasePageUrl)
            }
            File(context.filesDir, PENDING_CACHE_FILE).writeText(obj.toString(), Charsets.UTF_8)
        } catch (_: Exception) {
        }
    }

    fun loadPendingUpdate(context: Context, currentVersion: String): UpdateInfo? {
        val file = File(context.filesDir, PENDING_CACHE_FILE)
        if (!file.exists()) return null
        return try {
            val info = parseManifestJson(file.readText(Charsets.UTF_8), currentVersion)
            if (info != null && info.isUpdateAvailable) {
                info
            } else {
                file.delete()
                null
            }
        } catch (_: Exception) {
            file.delete()
            null
        }
    }

    fun clearPendingUpdate(context: Context) {
        try {
            File(context.filesDir, PENDING_CACHE_FILE).delete()
        } catch (_: Exception) {
        }
    }

    /**
     * Downloads the release APK into cacheDir/updates/update.apk, verifies SHA-256
     * if a .sha256 asset is available (reusing an already-verified cached APK if matching),
     * and returns the verified local File.
     */
    fun downloadAndVerifyApk(
        context: Context,
        info: UpdateInfo,
        onProgress: (Int) -> Unit
    ): Result<File> {
        val urlStr = info.apkUrl?.trim()
            ?: return Result.failure(IOException("Không tìm thấy file .apk trong bản Release."))
        if (!urlStr.startsWith("https://")) {
            return Result.failure(IOException("URL tải APK phải bắt đầu bằng https://"))
        }

        val expectedSha = info.sha256Url?.let { fetchExpectedSha256(it) }
        val updatesDir = File(context.cacheDir, "updates").apply { mkdirs() }
        val tmpFile = File(updatesDir, "update.apk.part")
        val finalFile = File(updatesDir, "update.apk")

        // Reuse previously downloaded APK if SHA-256 already matches (e.g. after granting install permission)
        if (expectedSha != null && finalFile.exists() && finalFile.length() > 100_000L) {
            val cachedSha = computeFileSha256(finalFile)
            if (cachedSha != null && cachedSha.equals(expectedSha, ignoreCase = true)) {
                onProgress(100)
                return Result.success(finalFile)
            }
        }

        var conn: HttpURLConnection? = null
        return try {
            conn = (URL(urlStr).openConnection() as HttpURLConnection).apply {
                requestMethod = "GET"
                instanceFollowRedirects = true
                connectTimeout = CONNECT_TIMEOUT_MS
                readTimeout = 45_000
                setRequestProperty("User-Agent", USER_AGENT)
            }
            if (conn.responseCode !in 200..299) {
                return Result.failure(IOException("Tải APK lỗi HTTP ${conn.responseCode}"))
            }

            val totalExpected = if (conn.contentLengthLong > 0L) conn.contentLengthLong else info.apkSizeBytes
            if (totalExpected > MAX_APK_BYTES) {
                return Result.failure(IOException("File APK vượt giới hạn an toàn 150 MB."))
            }

            val digest = MessageDigest.getInstance("SHA-256")
            conn.inputStream.use { input ->
                tmpFile.outputStream().buffered().use { output ->
                    val buf = ByteArray(16 * 1024)
                    var downloaded = 0L
                    var lastPct = -1
                    var read: Int
                    while (input.read(buf).also { read = it } != -1) {
                        downloaded += read
                        if (downloaded > MAX_APK_BYTES) {
                            throw IOException("File tải về vượt quá giới hạn 150 MB.")
                        }
                        digest.update(buf, 0, read)
                        output.write(buf, 0, read)
                        if (totalExpected > 0L) {
                            val pct = ((downloaded * 100L) / totalExpected).toInt().coerceIn(0, 100)
                            if (pct != lastPct) {
                                lastPct = pct
                                onProgress(pct)
                            }
                        }
                    }
                }
            }

            if (expectedSha != null) {
                val actualSha = digest.digest().joinToString("") { "%02x".format(it) }
                if (!actualSha.equals(expectedSha, ignoreCase = true)) {
                    tmpFile.delete()
                    return Result.failure(IOException("Mã kiểm tra SHA-256 không khớp! Đã hủy cài đặt để an toàn."))
                }
            }

            if (finalFile.exists()) finalFile.delete()
            if (!tmpFile.renameTo(finalFile)) {
                tmpFile.copyTo(finalFile, overwrite = true)
                tmpFile.delete()
            }
            onProgress(100)
            Result.success(finalFile)
        } catch (e: Exception) {
            tmpFile.delete()
            Result.failure(e)
        } finally {
            conn?.disconnect()
        }
    }

    fun launchInstaller(context: Context, apkFile: File): Boolean {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O && !context.packageManager.canRequestPackageInstalls()) {
            val settingsIntent = Intent(
                Settings.ACTION_MANAGE_UNKNOWN_APP_SOURCES,
                Uri.parse("package:${context.packageName}")
            ).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
            context.startActivity(settingsIntent)
            return false
        }

        val apkUri = FileProvider.getUriForFile(
            context,
            "${context.packageName}.fileprovider",
            apkFile
        )
        val installIntent = Intent(Intent.ACTION_VIEW).apply {
            setDataAndType(apkUri, "application/vnd.android.package-archive")
            addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
            addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        }
        context.startActivity(installIntent)
        return true
    }

    internal fun isNewerVersion(latest: String, current: String): Boolean {
        val lParts = parseVersionParts(latest)
        val cParts = parseVersionParts(current)
        val maxLen = maxOf(lParts.size, cParts.size)
        for (i in 0 until maxLen) {
            val l = lParts.getOrElse(i) { 0 }
            val c = cParts.getOrElse(i) { 0 }
            if (l != c) return l > c
        }
        return false
    }

    private fun parseVersionParts(v: String): List<Int> {
        return v.trim()
            .removePrefix("v")
            .removePrefix("V")
            .substringBefore('-')
            .split('.')
            .mapNotNull { it.toIntOrNull() }
    }

    private fun computeFileSha256(file: File): String? {
        return try {
            val md = MessageDigest.getInstance("SHA-256")
            file.inputStream().buffered().use { input ->
                val buf = ByteArray(16 * 1024)
                var read: Int
                while (input.read(buf).also { read = it } != -1) {
                    md.update(buf, 0, read)
                }
            }
            md.digest().joinToString("") { "%02x".format(it) }
        } catch (_: Exception) {
            null
        }
    }

    private fun fetchExpectedSha256(urlStr: String): String? {
        var conn: HttpURLConnection? = null
        return try {
            conn = (URL(urlStr).openConnection() as HttpURLConnection).apply {
                requestMethod = "GET"
                instanceFollowRedirects = true
                connectTimeout = 8_000
                readTimeout = 8_000
                setRequestProperty("User-Agent", USER_AGENT)
            }
            if (conn.responseCode !in 200..299) return null
            val text = conn.inputStream.bufferedReader(Charsets.UTF_8).use { it.readText() }.trim()
            val candidate = text.split(Regex("\\s+")).firstOrNull()?.lowercase() ?: return null
            if (candidate.length == 64 && candidate.all { it in '0'..'9' || it in 'a'..'f' }) {
                candidate
            } else {
                null
            }
        } catch (_: Exception) {
            null
        } finally {
            conn?.disconnect()
        }
    }
}
