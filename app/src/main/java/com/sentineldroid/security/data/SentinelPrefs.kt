package com.sentineldroid.security.data

import android.content.Context
import android.content.SharedPreferences

class SentinelPrefs(context: Context) {
    private val prefs: SharedPreferences =
        context.getSharedPreferences("sentinel_prefs", Context.MODE_PRIVATE)

    var upstreamDns: String
        get() = prefs.getString(KEY_UPSTREAM_DNS, DEFAULT_DNS) ?: DEFAULT_DNS
        set(value) = prefs.edit().putString(KEY_UPSTREAM_DNS, value.trim()).apply()

    var dohEnabled: Boolean
        get() = prefs.getBoolean(KEY_DOH_ENABLED, true)
        set(value) = prefs.edit().putBoolean(KEY_DOH_ENABLED, value).apply()

    var adBlockEnabled: Boolean
        get() = prefs.getBoolean(KEY_ADBLOCK_ENABLED, true)
        set(value) = prefs.edit().putBoolean(KEY_ADBLOCK_ENABLED, value).apply()

    var adBlockDomainCount: Int
        get() = prefs.getInt(KEY_ADBLOCK_COUNT, 0)
        set(value) = prefs.edit().putInt(KEY_ADBLOCK_COUNT, value).apply()

    var adBlockLastUpdated: String
        get() = prefs.getString(KEY_ADBLOCK_UPDATED, "Chưa cập nhật") ?: "Chưa cập nhật"
        set(value) = prefs.edit().putString(KEY_ADBLOCK_UPDATED, value).apply()

    var autoUpdateFeeds: Boolean
        get() = prefs.getBoolean(KEY_AUTO_UPDATE_FEEDS, true)
        set(value) = prefs.edit().putBoolean(KEY_AUTO_UPDATE_FEEDS, value).apply()

    var autoUpdateWifiOnly: Boolean
        get() = prefs.getBoolean(KEY_AUTO_UPDATE_WIFI_ONLY, false)
        set(value) = prefs.edit().putBoolean(KEY_AUTO_UPDATE_WIFI_ONLY, value).apply()

    var lastFeedDelta: Int
        get() = prefs.getInt(KEY_LAST_FEED_DELTA, 0)
        set(value) = prefs.edit().putInt(KEY_LAST_FEED_DELTA, value).apply()

    var virusTotalApiKey: String
        get() = prefs.getString(KEY_VT_API_KEY, "") ?: ""
        set(value) = prefs.edit().putString(KEY_VT_API_KEY, value.trim()).apply()

    var geminiApiKey: String
        get() = prefs.getString(KEY_GEMINI_API_KEY, "") ?: ""
        set(value) = prefs.edit().putString(KEY_GEMINI_API_KEY, value.trim()).apply()

    var geminiModel: String
        get() = prefs.getString(KEY_GEMINI_MODEL, DEFAULT_GEMINI_MODEL) ?: DEFAULT_GEMINI_MODEL
        set(value) = prefs.edit().putString(KEY_GEMINI_MODEL, value.trim()).apply()

    var geminiThinkingLevel: String
        get() = prefs.getString(KEY_GEMINI_THINKING, DEFAULT_GEMINI_THINKING) ?: DEFAULT_GEMINI_THINKING
        set(value) = prefs.edit().putString(KEY_GEMINI_THINKING, value.trim().lowercase()).apply()

    var iocRulesUrl: String
        get() = prefs.getString(KEY_IOC_RULES_URL, DEFAULT_IOC_RULES_URL) ?: DEFAULT_IOC_RULES_URL
        set(value) = prefs.edit().putString(KEY_IOC_RULES_URL, value.trim()).apply()

    var iocRuleCount: Int
        get() = prefs.getInt(KEY_IOC_RULE_COUNT, 30)
        set(value) = prefs.edit().putInt(KEY_IOC_RULE_COUNT, value).apply()

    var iocRulesUpdated: String
        get() = prefs.getString(KEY_IOC_RULES_UPDATED, "Mặc định (30 luật)") ?: "Mặc định (30 luật)"
        set(value) = prefs.edit().putString(KEY_IOC_RULES_UPDATED, value).apply()

    var feedLastUpdated: String
        get() = prefs.getString(KEY_FEED_UPDATED, "Chưa cập nhật") ?: "Chưa cập nhật"
        set(value) = prefs.edit().putString(KEY_FEED_UPDATED, value).apply()

    var feedDomainCount: Int
        get() = prefs.getInt(KEY_FEED_COUNT, 0)
        set(value) = prefs.edit().putInt(KEY_FEED_COUNT, value).apply()

    var autoCheckAppUpdate: Boolean
        get() = prefs.getBoolean(KEY_AUTO_CHECK_APP_UPDATE, true)
        set(value) = prefs.edit().putBoolean(KEY_AUTO_CHECK_APP_UPDATE, value).apply()

    var lastUpdateCheckMs: Long
        get() = prefs.getLong(KEY_LAST_UPDATE_CHECK_MS, 0L)
        set(value) = prefs.edit().putLong(KEY_LAST_UPDATE_CHECK_MS, value).apply()

    var dismissedUpdateVersion: String
        get() = prefs.getString(KEY_DISMISSED_UPDATE_VERSION, "") ?: ""
        set(value) = prefs.edit().putString(KEY_DISMISSED_UPDATE_VERSION, value.trim()).apply()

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
        private const val KEY_DOH_ENABLED = "doh_enabled"
        const val KEY_ADBLOCK_ENABLED = "adblock_enabled"
        private const val KEY_ADBLOCK_COUNT = "adblock_domain_count"
        private const val KEY_ADBLOCK_UPDATED = "adblock_last_updated"
        private const val KEY_AUTO_UPDATE_FEEDS = "auto_update_feeds"
        private const val KEY_AUTO_UPDATE_WIFI_ONLY = "auto_update_wifi_only"
        private const val KEY_LAST_FEED_DELTA = "last_feed_delta"
        private const val KEY_VT_API_KEY = "vt_api_key"
        private const val KEY_GEMINI_API_KEY = "gemini_api_key"
        private const val KEY_GEMINI_MODEL = "gemini_model"
        const val DEFAULT_GEMINI_MODEL = "gemini-3.5-flash-lite"
        private const val KEY_GEMINI_THINKING = "gemini_thinking_level"
        const val DEFAULT_GEMINI_THINKING = "high"
        private const val KEY_IOC_RULES_URL = "ioc_rules_url"
        private const val KEY_IOC_RULE_COUNT = "ioc_rule_count"
        private const val KEY_IOC_RULES_UPDATED = "ioc_rules_updated"
        const val DEFAULT_IOC_RULES_URL = "https://raw.githubusercontent.com/capri-07/SentinelDroid/main/ioc_rules.json"
        const val KEY_CUSTOM_BLOCKS = "custom_blocked_domains"
        private const val KEY_FEED_UPDATED = "feed_last_updated"
        private const val KEY_FEED_COUNT = "feed_domain_count"
        private const val KEY_AUTO_CHECK_APP_UPDATE = "auto_check_app_update"
        private const val KEY_LAST_UPDATE_CHECK_MS = "last_update_check_ms"
        private const val KEY_DISMISSED_UPDATE_VERSION = "dismissed_update_version"
        const val DEFAULT_DNS = "9.9.9.9"
        const val DEFAULT_DOH_ENDPOINT = "https://dns.quad9.net/dns-query"

        val DNS_PRESETS = listOf(
            "9.9.9.9" to "Quad9 (Chặn mã độc)",
            "1.1.1.2" to "Cloudflare Security",
            "94.140.14.14" to "AdGuard DNS",
            "1.1.1.1" to "Cloudflare Nhanh"
        )

        val DOH_ENDPOINTS = mapOf(
            "9.9.9.9" to "https://dns.quad9.net/dns-query",
            "1.1.1.2" to "https://security.cloudflare-dns.com/dns-query",
            "94.140.14.14" to "https://dns.adguard-dns.com/dns-query",
            "1.1.1.1" to "https://cloudflare-dns.com/dns-query"
        )

        fun dohEndpointFor(upstreamIp: String): String {
            return DOH_ENDPOINTS[upstreamIp.trim()] ?: DEFAULT_DOH_ENDPOINT
        }
    }
}
