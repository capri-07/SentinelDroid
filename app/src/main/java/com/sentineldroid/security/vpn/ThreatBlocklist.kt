package com.sentineldroid.security.vpn

import kotlin.math.ln

enum class BlockCategory {
    NONE,
    CUSTOM,
    THREAT,
    AD
}

data class BlockMatch(
    val blocked: Boolean,
    val reason: String,
    val category: BlockCategory = if (blocked) BlockCategory.THREAT else BlockCategory.NONE
)

object ThreatBlocklist {
    @Volatile
    private var externalBlockedDomains: Set<String> = emptySet()

    @Volatile
    private var externalAdDomains: Set<String> = emptySet()

    fun replaceExternalDomains(domains: Set<String>) {
        externalBlockedDomains = domains
    }

    fun externalDomainCount(): Int = externalBlockedDomains.size

    fun replaceExternalAdDomains(domains: Set<String>) {
        externalAdDomains = domains
    }

    fun externalAdDomainCount(): Int = externalAdDomains.size

    private val exactBlockedDomains = setOf(
        "coinhive.com",
        "coin-hive.com",
        "cryptoloot.pro",
        "jsecoin.com",
        "authedmine.com",
        "webminepool.com",
        "minero.cc",
        "2giga.link",
        "crypto-loot.com",
        "miner.pr0gramm.com"
    )

    private val browserDohCanaryDomains = setOf(
        "use-application-dns.net",
        "_dns.resolver.arpa"
    )

    // Built-in global, mobile SDK, OEM (OPPO/ColorOS/Realme/Xiaomi) & VN web ad networks
    private val builtInAdDomains = setOf(
        "doubleclick.net",
        "googlesyndication.com",
        "googleadservices.com",
        "adservice.google.com",
        "pagead2.googlesyndication.com",
        "tpc.googlesyndication.com",
        "app-measurement.com",
        "events.data.microsoft.com",
        "telemetry.sdk.inmobi.com",
        "inmobi.com",
        "ads.mopub.com",
        "analytics.tiktok.com",
        "ads.tiktok.com",
        "ads-sg.tiktok.com",
        "log-va.tiktokv.com",
        "pangle.io",
        "ads.facebook.com",
        "an.facebook.com",
        "unityads.unity3d.com",
        "supersonicads.com",
        "tapjoy.com",
        "ironsrc.com",
        "applovin.com",
        "applvn.com",
        "vungle.com",
        "chartboost.com",
        "adcolony.com",
        "rayjump.com",
        "mintegral.com",
        "startappservice.com",
        "adsterra.com",
        "propellerads.com",
        "popads.net",
        "popcash.net",
        "exoclick.com",
        "trafficjunky.net",
        "juicyads.com",
        "mgid.com",
        "media.net",
        "smartadserver.com",
        "quantserve.com",
        "admicro.vn",
        "vcmedia.vn",
        "adtima.vn",
        "adtimaserver.vn",
        "eclick.vn",
        "yomedia.vn",
        "ants.vn",
        "novanet.vn",
        "ambientplatform.vn",
        "blueserving.com",
        "adsfs.oppomobile.com",
        "adx.ads.oppomobile.com",
        "ck.ads.oppomobile.com",
        "data.ads.oppomobile.com",
        "bdapi-ads.realmemobile.com",
        "ad.xiaomi.com",
        "sdkconfig.ad.xiaomi.com"
    )

    // Extra aggressive OEM telemetry, session replay & social ad trackers (active when strictAdBlock = true)
    private val strictTrackerDomains = setOf(
        "iot-logser.realme.com",
        "tracking.miui.com",
        "data.mistat.xiaomi.com",
        "tr.snapchat.com",
        "ads-api.twitter.com",
        "analytics.twitter.com",
        "ads.linkedin.com",
        "bat.bing.com",
        "clarity.ms",
        "hotjar.com",
        "mouseflow.com",
        "fullstory.com",
        "luckyorange.com",
        "mixpanel.com",
        "amplitude.com",
        "clevertap-prod.com",
        "braze.com",
        "onesignal.com"
    )

    private val adSuffixes = listOf(
        ".doubleclick.net",
        ".googlesyndication.com",
        ".adnxs.com",
        ".rubiconproject.com",
        ".pubmatic.com",
        ".criteo.com",
        ".criteo.net",
        ".taboola.com",
        ".outbrain.com",
        ".scorecardresearch.com",
        ".moatads.com",
        ".appsflyer.com",
        ".appsflyersdk.com",
        ".adjust.com",
        ".branch.io",
        ".flurry.com",
        ".adsrvr.org",
        ".openx.net",
        ".casalemedia.com",
        ".amazon-adsystem.com",
        ".ads.oppomobile.com"
    )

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
        ".githubusercontent.com",
        ".apple-dns.net",
        ".icloud.com"
    )

    private val localLanSuffixes = listOf(
        ".local",
        ".lan",
        ".home.arpa",
        ".internal",
        ".localhost",
        ".localdomain"
    )

    private val heuristicPatterns = listOf(
        Regex("(^|[.-])(coinhive|cryptominer|xmrig|malware|phish|keylog|stealer|ransom)([.-]|$)"),
        Regex("(^|[.-])(c2-server|botnet|trojan|spyware|drainer)([.-]|$)")
    )

    private val suspiciousTlds = setOf(".zip", ".mov", ".top", ".gq", ".tk", ".ml", ".cf", ".xyz", ".click", ".icu", ".buzz")
    private val lureKeywords = listOf("login", "verify", "bank", "secure", "wallet", "update", "account", "otp", "paypal", "google", "vietcombank", "mbbank", "techcombank")
    private val vowels = setOf('a', 'e', 'i', 'o', 'u')

    fun isLocalLanDomain(domain: String): Boolean {
        val d = domain.lowercase().trimEnd('.')
        return d == "localhost" || localLanSuffixes.any { d.endsWith(it) }
    }

    fun isExplicitlyAllowed(domain: String, customAllowed: Set<String>): String? {
        if (customAllowed.isEmpty()) return null
        val d = domain.lowercase().trimEnd('.')
        for (allow in customAllowed) {
            if (d == allow || d.endsWith(".$allow")) {
                return allow
            }
        }
        return null
    }

    fun check(
        domain: String,
        customBlocked: Set<String>,
        customAllowed: Set<String> = emptySet(),
        adBlockEnabled: Boolean = true,
        strictAdBlock: Boolean = false
    ): BlockMatch {
        val d = domain.lowercase().trimEnd('.')
        if (d.isEmpty()) return BlockMatch(false, "OK", BlockCategory.NONE)

        // 0. User Whitelist / Allowlist always wins
        val allowRule = isExplicitlyAllowed(d, customAllowed)
        if (allowRule != null) {
            return BlockMatch(false, "Whitelist ($allowRule)", BlockCategory.NONE)
        }

        // 1. User custom blacklist rules
        for (rule in customBlocked) {
            if (d == rule || d.endsWith(".$rule")) {
                return BlockMatch(true, "Luật tự chặn ($rule)", BlockCategory.CUSTOM)
            }
        }

        // 2. Live downloaded threat feeds (O(depth) parent-domain lookup)
        val extHit = matchDomainSet(d, externalBlockedDomains)
        if (extHit != null) {
            return BlockMatch(true, "Threat feed ($extHit)", BlockCategory.THREAT)
        }

        // 3. Built-in malware / cryptominer list
        val exactHit = matchDomainSet(d, exactBlockedDomains)
        if (exactHit != null) {
            return BlockMatch(true, "Blocklist mã độc ($exactHit)", BlockCategory.THREAT)
        }

        // 4. Web AdBlock, OEM telemetry & tracker layer
        if (adBlockEnabled) {
            if (d in browserDohCanaryDomains) {
                return BlockMatch(true, "Chống browser né VPN (DoH canary)", BlockCategory.THREAT)
            }

            val adFeedHit = matchDomainSet(d, externalAdDomains)
            if (adFeedHit != null) {
                return BlockMatch(true, "Quảng cáo web ($adFeedHit)", BlockCategory.AD)
            }

            val builtInAdHit = matchDomainSet(d, builtInAdDomains)
            if (builtInAdHit != null) {
                return BlockMatch(true, "Quảng cáo / OEM ($builtInAdHit)", BlockCategory.AD)
            }

            if (strictAdBlock) {
                val strictHit = matchDomainSet(d, strictTrackerDomains)
                if (strictHit != null) {
                    return BlockMatch(true, "Tracker chuyên sâu ($strictHit)", BlockCategory.AD)
                }
            }

            for (suffix in adSuffixes) {
                if (d.endsWith(suffix)) {
                    return BlockMatch(true, "Mạng quảng cáo / tracking", BlockCategory.AD)
                }
            }
        }

        // 5. Heuristic malware / phishing keywords
        for (regex in heuristicPatterns) {
            if (regex.containsMatchIn(d)) {
                return BlockMatch(true, "Mẫu tên miền khả nghi", BlockCategory.THREAT)
            }
        }

        // 6. High-risk phishing TLDs combined with bank/login lures
        val hasRiskyTld = suspiciousTlds.any { d.endsWith(it) }
        if (hasRiskyTld && lureKeywords.any { d.contains(it) }) {
            return BlockMatch(true, "Nghi vấn phishing (TLD rủi ro)", BlockCategory.THREAT)
        }

        // 7. Punycode / IDN homograph phishing combined with lure keywords
        if (d.contains("xn--") && (hasRiskyTld || lureKeywords.any { d.contains(it) })) {
            return BlockMatch(true, "Nghi vấn giả mạo Punycode (IDN)", BlockCategory.THREAT)
        }

        // 8. DNS tunneling & DGA
        val isKnownInfra = infraAllowSuffixes.any { d.endsWith(it) }
        if (!isKnownInfra) {
            val labels = d.split('.')
            if (labels.size >= 2) {
                for (i in 0 until labels.size - 1) {
                    val label = labels[i]
                    if (label.length >= 50 && labelEntropy(label) >= 3.8) {
                        return BlockMatch(true, "Nghi vấn DNS tunneling (nhãn quá dài)", BlockCategory.THREAT)
                    }
                    if (isLikelyDgaLabel(label)) {
                        return BlockMatch(true, "Nghi vấn DGA / C2 ngẫu nhiên", BlockCategory.THREAT)
                    }
                }
            }
        }

        return BlockMatch(false, "Cho phép", BlockCategory.NONE)
    }

    /**
     * Checks unmasked CNAME targets in DNS answers against Threat & AdBlock lists.
     */
    fun checkCnameChain(
        cnameTargets: List<String>,
        customBlocked: Set<String>,
        customAllowed: Set<String>,
        adBlockEnabled: Boolean,
        strictAdBlock: Boolean
    ): BlockMatch? {
        for (target in cnameTargets) {
            val res = check(
                domain = target,
                customBlocked = customBlocked,
                customAllowed = customAllowed,
                adBlockEnabled = adBlockEnabled,
                strictAdBlock = strictAdBlock
            )
            if (res.blocked) {
                return BlockMatch(
                    blocked = true,
                    reason = "CNAME ẩn -> $target",
                    category = res.category
                )
            }
        }
        return null
    }

    private fun matchDomainSet(domain: String, set: Set<String>): String? {
        if (set.isEmpty()) return null
        var candidate = domain
        while (candidate.contains('.')) {
            if (candidate in set) return candidate
            val dot = candidate.indexOf('.')
            if (dot < 0 || dot + 1 >= candidate.length) break
            candidate = candidate.substring(dot + 1)
        }
        return null
    }

    internal fun isLikelyDgaLabel(label: String): Boolean {
        if (label.length < 16 || label.length > 63) return false
        val alnum = label.filter { it.isLetterOrDigit() }
        if (alnum.length < 16) return false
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
