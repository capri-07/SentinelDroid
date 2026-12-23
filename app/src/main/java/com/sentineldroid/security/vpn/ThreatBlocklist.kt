package com.sentineldroid.security.vpn

import kotlin.math.ln

data class BlockMatch(
    val blocked: Boolean,
    val reason: String
)

object ThreatBlocklist {
    @Volatile
    private var externalBlockedDomains: Set<String> = emptySet()

    fun replaceExternalDomains(domains: Set<String>) {
        externalBlockedDomains = domains
    }

    fun externalDomainCount(): Int = externalBlockedDomains.size

    private val exactBlockedDomains = setOf(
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

    // Safe CDN / cloud infrastructure suffixes skipped by DGA / tunneling heuristics
    private val infraAllowSuffixes = listOf(
        ".cloudfront.net",
        ".akamaiedge.net",
        ".akamaihd.net",
        ".googleusercontent.com",
        ".gstatic.com",
        ".googlevideo.com",
        ".googleapis.com",
        ".fbcdn.net",
        ".cdninstagram.com",
        ".amazonaws.com",
        ".azureedge.net",
        ".cloudflare.net",
        ".fastly.net",
        ".github.io",
        ".githubusercontent.com"
    )

    private val heuristicPatterns = listOf(
        Regex("(^|[.-])(coinhive|cryptominer|xmrig|malware|phish|keylog|stealer|ransom)([.-]|$)"),
        Regex("(^|[.-])(c2-server|botnet|trojan|spyware)([.-]|$)")
    )

    private val suspiciousTlds = setOf(".zip", ".mov", ".top", ".gq", ".tk", ".ml", ".cf", ".xyz", ".click")
    private val lureKeywords = listOf("login", "verify", "bank", "secure", "wallet", "update", "account", "otp", "paypal", "google")
    private val vowels = setOf('a', 'e', 'i', 'o', 'u')

    fun check(domain: String, customBlocked: Set<String>): BlockMatch {
        val d = domain.lowercase().trimEnd('.')
        if (d.isEmpty()) return BlockMatch(false, "OK")

        // 1. User custom rules
        for (rule in customBlocked) {
            if (d == rule || d.endsWith(".$rule")) {
                return BlockMatch(true, "Luật tự chặn ($rule)")
            }
        }

        // 2. Live downloaded threat feeds (O(depth) parent-domain lookup)
        val ext = externalBlockedDomains
        if (ext.isNotEmpty()) {
            var candidate = d
            while (candidate.contains('.')) {
                if (candidate in ext) {
                    return BlockMatch(true, "Threat feed ($candidate)")
                }
                val dot = candidate.indexOf('.')
                if (dot < 0 || dot + 1 >= candidate.length) break
                candidate = candidate.substring(dot + 1)
            }
        }

        // 3. Built-in exact sample list
        if (d in exactBlockedDomains) {
            return BlockMatch(true, "Blocklist mã độc / tracker")
        }

        // 4. Suffix blocklist
        for (suffix in suspiciousSuffixes) {
            if (d.endsWith(suffix)) {
                return BlockMatch(true, "Mạng tracking / quảng cáo")
            }
        }

        // 5. Heuristic malware / phishing keywords
        for (regex in heuristicPatterns) {
            if (regex.containsMatchIn(d)) {
                return BlockMatch(true, "Mẫu tên miền khả nghi")
            }
        }

        // 6. High-risk phishing TLDs combined with bank/login lures
        val hasRiskyTld = suspiciousTlds.any { d.endsWith(it) }
        if (hasRiskyTld && lureKeywords.any { d.contains(it) }) {
            return BlockMatch(true, "Nghi vấn phishing (TLD rủi ro)")
        }

        // 7. Punycode / IDN homograph phishing combined with lure keywords
        if (d.contains("xn--") && (hasRiskyTld || lureKeywords.any { d.contains(it) })) {
            return BlockMatch(true, "Nghi vấn giả mạo Punycode (IDN)")
        }

        // 8. DNS tunneling & DGA (skip known major CDN/cloud suffixes to minimize false positives)
        val isKnownInfra = infraAllowSuffixes.any { d.endsWith(it) }
        if (!isKnownInfra) {
            val labels = d.split('.')
            if (labels.size >= 2) {
                for (i in 0 until labels.size - 1) {
                    val label = labels[i]
                    if (label.length >= 50 && labelEntropy(label) >= 3.8) {
                        return BlockMatch(true, "Nghi vấn DNS tunneling (nhãn quá dài)")
                    }
                    if (isLikelyDgaLabel(label)) {
                        return BlockMatch(true, "Nghi vấn DGA / C2 ngẫu nhiên")
                    }
                }
            }
        }

        return BlockMatch(false, "Cho phép")
    }

    /**
     * Detects Domain Generation Algorithm (DGA) style labels using length,
     * Shannon entropy, vowel scarcity, and digit density.
     */
    internal fun isLikelyDgaLabel(label: String): Boolean {
        if (label.length < 16 || label.length > 63) return false
        val alnum = label.filter { it.isLetterOrDigit() }
        if (alnum.length < 16) return false
        // Skip pure hex hashes of CDN versions only when short; DGA typically mixes letters & digits randomly
        val letters = alnum.count { it.isLetter() }
        if (letters < 6) return false
        val vowelRatio = alnum.count { it in vowels }.toDouble() / letters.toDouble()
        val digitRatio = alnum.count { it.isDigit() }.toDouble() / alnum.length.toDouble()
        val entropy = labelEntropy(alnum)
        return entropy >= 3.85 && (vowelRatio < 0.18 || digitRatio >= 0.35)
    }

    internal fun labelEntropy(s: String): Double {
        if (s.isEmpty()) return 0.0
        val counts = HashMap<Char, Int>(26)
        for (ch in s) {
            counts[ch] = (counts[ch] ?: 0) + 1
        }
        val len = s.length.toDouble()
        var h = 0.0
        for (c in counts.values) {
            val p = c.toDouble() / len
            h -= p * (ln(p) / ln(2.0))
        }
        return h
    }
}
