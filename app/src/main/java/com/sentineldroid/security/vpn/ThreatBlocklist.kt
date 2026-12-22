package com.sentineldroid.security.vpn

data class BlockMatch(
    val blocked: Boolean,
    val reason: String
)

object ThreatBlocklist {
    private val exactBlockedDomains = setOf(
        // Malware / C2 / Mining / Known telemetry-tracker infrastructure samples
        "coinhive.com",
        "coin-hive.com",
        "cryptoloot.pro",
        "jsecoin.com",
        "authedmine.com",
        "webminepool.com",
        "minero.cc",
        "2giga.link",
        "doubleclick.net",
        "googlesyndication.com",
        "googleadservices.com",
        "adservice.google.com",
        "app-measurement.com",
        "events.data.microsoft.com",
        "telemetry.sdk.inmobi.com",
        "ads.mopub.com",
        "graph.instagram.com",
        "analytics.tiktok.com",
        "log-va.tiktokv.com",
        "ads.facebook.com",
        "an.facebook.com",
        "unityads.unity3d.com",
        "supersonicads.com",
        "tapjoy.com",
        "ironsrc.com",
        "applovin.com"
    )

    private val suspiciousSuffixes = listOf(
        ".doubleclick.net",
        ".googlesyndication.com",
        ".adnxs.com",
        ".rubiconproject.com",
        ".pubmatic.com",
        ".criteo.com",
        ".taboola.com",
        ".outbrain.com",
        ".scorecardresearch.com",
        ".moatads.com",
        ".appsflyer.com",
        ".adjust.com",
        ".branch.io",
        ".flurry.com"
    )

    private val heuristicPatterns = listOf(
        Regex("(^|[.-])(coinhive|cryptominer|xmrig|malware|phish|keylog|stealer|ransom)([.-]|$)"),
        Regex("(^|[.-])(c2-server|botnet|trojan|spyware)([.-]|$)")
    )

    private val suspiciousTlds = setOf(".zip", ".mov", ".top", ".gq", ".tk", ".ml", ".cf")

    fun check(domain: String, customBlocked: Set<String>): BlockMatch {
        val d = domain.lowercase().trimEnd('.')
        if (d.isEmpty()) return BlockMatch(false, "OK")

        // 1. User custom rules
        for (rule in customBlocked) {
            if (d == rule || d.endsWith(".$rule")) {
                return BlockMatch(true, "Luật tự chặn ($rule)")
            }
        }

        // 2. Exact known blocklist
        if (d in exactBlockedDomains) {
            return BlockMatch(true, "Blocklist mã độc / tracker")
        }

        // 3. Suffix blocklist
        for (suffix in suspiciousSuffixes) {
            if (d.endsWith(suffix)) {
                return BlockMatch(true, "Mạng tracking / quảng cáo")
            }
        }

        // 4. Heuristic malware / phishing keywords
        for (regex in heuristicPatterns) {
            if (regex.containsMatchIn(d)) {
                return BlockMatch(true, "Mẫu tên miền khả nghi")
            }
        }

        // 5. High-risk phishing TLDs combined with bank/login lures
        val hasRiskyTld = suspiciousTlds.any { d.endsWith(it) }
        if (hasRiskyTld && (d.contains("login") || d.contains("verify") || d.contains("bank") ||
                d.contains("secure") || d.contains("wallet") || d.contains("update"))
        ) {
            return BlockMatch(true, "Nghi vấn phishing (TLD rủi ro)")
        }

        return BlockMatch(false, "Cho phép")
    }
}
