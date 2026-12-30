package com.sentineldroid.security.data

import android.content.Context
import android.content.SharedPreferences

class SentinelPrefs(context: Context) {
    private val prefs: SharedPreferences =
        context.getSharedPreferences("sentinel_prefs", Context.MODE_PRIVATE)

    var upstreamDns: String
        get() = prefs.getString(KEY_UPSTREAM_DNS, DEFAULT_DNS) ?: DEFAULT_DNS
        set(value) = prefs.edit().putString(KEY_UPSTREAM_DNS, value.trim()).apply()

    var customDohUrl: String
        get() = prefs.getString(KEY_CUSTOM_DOH_URL, "") ?: ""
        set(value) = prefs.edit().putString(KEY_CUSTOM_DOH_URL, value.trim()).apply()

    var dohEnabled: Boolean
        get() = prefs.getBoolean(KEY_DOH_ENABLED, true)
        set(value) = prefs.edit().putBoolean(KEY_DOH_ENABLED, value).apply()

    var dnsRebindProtection: Boolean
        get() = prefs.getBoolean(KEY_DNS_REBIND_PROTECTION, true)
        set(value) = prefs.edit().putBoolean(KEY_DNS_REBIND_PROTECTION, value).apply()

    var cnameUnmasking: Boolean
        get() = prefs.getBoolean(KEY_CNAME_UNMASKING, true)
        set(value) = prefs.edit().putBoolean(KEY_CNAME_UNMASKING, value).apply()

    var adBlockEnabled: Boolean
        get() = prefs.getBoolean(KEY_ADBLOCK_ENABLED, true)
        set(value) = prefs.edit().putBoolean(KEY_ADBLOCK_ENABLED, value).apply()

    var strictAdBlock: Boolean
        get() = prefs.getBoolean(KEY_STRICT_ADBLOCK, false)
        set(value) = prefs.edit().putBoolean(KEY_STRICT_ADBLOCK, value).apply()

    var zeroIpBlockResponse: Boolean
        get() = prefs.getBoolean(KEY_ZERO_IP_RESPONSE, true)
        set(value) = prefs.edit().putBoolean(KEY_ZERO_IP_RESPONSE, value).apply()

    var ipv6VpnEnabled: Boolean
        get() = prefs.getBoolean(KEY_IPV6_VPN_ENABLED, true)
        set(value) = prefs.edit().putBoolean(KEY_IPV6_VPN_ENABLED, value).apply()

    var autoStartOnBoot: Boolean
        get() = prefs.getBoolean(KEY_AUTO_START_BOOT, false)
        set(value) = prefs.edit().putBoolean(KEY_AUTO_START_BOOT, value).apply()

    var auditSystemApps: Boolean
        get() = prefs.getBoolean(KEY_AUDIT_SYSTEM_APPS, false)
        set(value) = prefs.edit().putBoolean(KEY_AUDIT_SYSTEM_APPS, value).apply()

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
        get() = prefs.getInt(KEY_IOC_RULE_COUNT, 55)
        set(value) = prefs.edit().putInt(KEY_IOC_RULE_COUNT, value).apply()

    var iocRulesUpdated: String
        get() = prefs.getString(KEY_IOC_RULES_UPDATED, "Mặc định (55 luật)") ?: "Mặc định (55 luật)"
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

    fun activeDohEndpoint(): String {
        val custom = customDohUrl.trim()
        if (custom.startsWith("https://") && custom.length > 12) {
            return custom
        }
        return dohEndpointFor(upstreamDns)
    }

    fun getCustomBlockedDomains(): Set<String> {
        return prefs.getStringSet(KEY_CUSTOM_BLOCKS, emptySet())
            ?.map { it.lowercase().trim() }
            ?.filter { it.isNotEmpty() }
            ?.toSet() ?: emptySet()
    }

    fun addCustomBlockedDomain(domain: String) {
        val clean = sanitizeDomain(domain)
        if (clean.isEmpty()) return
        val updatedBlocks = getCustomBlockedDomains().toMutableSet().apply { add(clean) }
        val updatedAllows = getCustomAllowedDomains().toMutableSet().apply { remove(clean) }
        prefs.edit()
            .putStringSet(KEY_CUSTOM_BLOCKS, updatedBlocks)
            .putStringSet(KEY_CUSTOM_ALLOWS, updatedAllows)
            .apply()
    }

    fun removeCustomBlockedDomain(domain: String) {
        val updated = getCustomBlockedDomains().toMutableSet()
        updated.remove(sanitizeDomain(domain))
        prefs.edit().putStringSet(KEY_CUSTOM_BLOCKS, updated).apply()
    }

    fun getCustomAllowedDomains(): Set<String> {
        return prefs.getStringSet(KEY_CUSTOM_ALLOWS, emptySet())
            ?.map { it.lowercase().trim() }
            ?.filter { it.isNotEmpty() }
            ?.toSet() ?: emptySet()
    }

    fun addCustomAllowedDomain(domain: String) {
        val clean = sanitizeDomain(domain)
        if (clean.isEmpty()) return
        val updatedAllows = getCustomAllowedDomains().toMutableSet().apply { add(clean) }
        val updatedBlocks = getCustomBlockedDomains().toMutableSet().apply { remove(clean) }
        prefs.edit()
            .putStringSet(KEY_CUSTOM_ALLOWS, updatedAllows)
            .putStringSet(KEY_CUSTOM_BLOCKS, updatedBlocks)
            .apply()
    }

    fun removeCustomAllowedDomain(domain: String) {
        val updated = getCustomAllowedDomains().toMutableSet()
        updated.remove(sanitizeDomain(domain))
        prefs.edit().putStringSet(KEY_CUSTOM_ALLOWS, updated).apply()
    }

    fun getVpnBypassPackages(): Set<String> {
        return prefs.getStringSet(KEY_VPN_BYPASS_PKGS, emptySet())
            ?.map { it.trim() }
            ?.filter { it.isNotEmpty() }
            ?.toSet() ?: emptySet()
    }

    fun setVpnBypassPackage(packageName: String, bypassed: Boolean) {
        val clean = packageName.trim()
        if (clean.isEmpty()) return
        val updated = getVpnBypassPackages().toMutableSet()
        if (bypassed) updated.add(clean) else updated.remove(clean)
        prefs.edit().putStringSet(KEY_VPN_BYPASS_PKGS, updated).apply()
    }

    private fun sanitizeDomain(raw: String): String {
        return raw.lowercase().trim()
            .removePrefix("https://")
            .removePrefix("http://")
            .removePrefix("*.")
            .substringBefore("/")
            .substringBefore(":")
            .trim('.')
    }

    companion object {
        const val KEY_UPSTREAM_DNS = "upstream_dns"
        const val KEY_CUSTOM_DOH_URL = "custom_doh_url"
        const val KEY_DOH_ENABLED = "doh_enabled"
        const val KEY_DNS_REBIND_PROTECTION = "dns_rebind_protection"
        const val KEY_CNAME_UNMASKING = "cname_unmasking"
        const val KEY_ADBLOCK_ENABLED = "adblock_enabled"
        const val KEY_STRICT_ADBLOCK = "strict_adblock"
        const val KEY_ZERO_IP_RESPONSE = "zero_ip_block_response"
        const val KEY_IPV6_VPN_ENABLED = "ipv6_vpn_enabled"
        const val KEY_AUTO_START_BOOT = "auto_start_vpn_boot"
        const val KEY_AUDIT_SYSTEM_APPS = "audit_system_apps"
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
        const val KEY_CUSTOM_ALLOWS = "custom_allowed_domains"
        const val KEY_VPN_BYPASS_PKGS = "vpn_bypass_packages"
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
            "94.140.14.14" to "AdGuard DNS (Chặn QC)",
            "194.242.2.4" to "Mullvad AdBlock",
            "1.1.1.3" to "Cloudflare Family",
            "1.1.1.1" to "Cloudflare Nhanh",
            "8.8.8.8" to "Google Public DNS"
        )

        val DOH_ENDPOINTS = mapOf(
            "9.9.9.9" to "https://dns.quad9.net/dns-query",
            "1.1.1.2" to "https://security.cloudflare-dns.com/dns-query",
            "94.140.14.14" to "https://dns.adguard-dns.com/dns-query",
            "194.242.2.4" to "https://adblock.dns.mullvad.net/dns-query",
            "1.1.1.3" to "https://family.cloudflare-dns.com/dns-query",
            "1.1.1.1" to "https://cloudflare-dns.com/dns-query",
            "8.8.8.8" to "https://dns.google/dns-query"
        )

        val GEMINI_MODELS = listOf(
            "gemini-3.5-flash-lite" to "3.5 Flash-Lite",
            "gemini-2.5-flash" to "2.5 Flash",
            "gemini-2.5-pro" to "2.5 Pro"
        )

        fun dohEndpointFor(upstreamIp: String): String {
            return DOH_ENDPOINTS[upstreamIp.trim()] ?: DEFAULT_DOH_ENDPOINT
        }
    }
}
