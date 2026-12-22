package com.sentineldroid.security.data

import android.content.Context
import android.content.SharedPreferences

class SentinelPrefs(context: Context) {
    private val prefs: SharedPreferences =
        context.getSharedPreferences("sentinel_prefs", Context.MODE_PRIVATE)

    var upstreamDns: String
        get() = prefs.getString(KEY_UPSTREAM_DNS, DEFAULT_DNS) ?: DEFAULT_DNS
        set(value) = prefs.edit().putString(KEY_UPSTREAM_DNS, value.trim()).apply()

    var virusTotalApiKey: String
        get() = prefs.getString(KEY_VT_API_KEY, "") ?: ""
        set(value) = prefs.edit().putString(KEY_VT_API_KEY, value.trim()).apply()

    fun getCustomBlockedDomains(): Set<String> {
        return prefs.getStringSet(KEY_CUSTOM_BLOCKS, emptySet())
            ?.map { it.lowercase().trim() }
            ?.filter { it.isNotEmpty() }
            ?.toSet() ?: emptySet()
    }

    fun addCustomBlockedDomain(domain: String) {
        val clean = domain.lowercase().trim()
            .removePrefix("https://")
            .removePrefix("http://")
            .substringBefore("/")
            .trim('.')
        if (clean.isEmpty()) return
        val updated = getCustomBlockedDomains().toMutableSet()
        updated.add(clean)
        prefs.edit().putStringSet(KEY_CUSTOM_BLOCKS, updated).apply()
    }

    fun removeCustomBlockedDomain(domain: String) {
        val updated = getCustomBlockedDomains().toMutableSet()
        updated.remove(domain.lowercase().trim())
        prefs.edit().putStringSet(KEY_CUSTOM_BLOCKS, updated).apply()
    }

    companion object {
        private const val KEY_UPSTREAM_DNS = "upstream_dns"
        private const val KEY_VT_API_KEY = "vt_api_key"
        private const val KEY_CUSTOM_BLOCKS = "custom_blocked_domains"
        const val DEFAULT_DNS = "9.9.9.9" // Quad9 malware-blocking DNS

        val DNS_PRESETS = listOf(
            "9.9.9.9" to "Quad9 (Chặn mã độc)",
            "1.1.1.2" to "Cloudflare Security",
            "94.140.14.14" to "AdGuard DNS",
            "1.1.1.1" to "Cloudflare Nhanh"
        )
    }
}
