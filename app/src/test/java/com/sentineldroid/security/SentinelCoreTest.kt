package com.sentineldroid.security

import com.sentineldroid.security.updater.AppUpdater
import com.sentineldroid.security.vpn.BlockCategory
import com.sentineldroid.security.vpn.DnsCache
import com.sentineldroid.security.vpn.DoHResolver
import com.sentineldroid.security.vpn.PacketUtils
import com.sentineldroid.security.vpn.ThreatBlocklist
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.nio.ByteBuffer
import java.nio.ByteOrder

class SentinelCoreTest {

    private fun buildSimpleAResponse(domain: String, ipBytes: ByteArray, adFlag: Boolean = false): ByteArray {
        val labels = domain.split('.')
        val nameLen = labels.sumOf { it.length + 1 } + 1
        val total = 12 + nameLen + 4 + 12 + 4
        val buf = ByteBuffer.allocate(total).order(ByteOrder.BIG_ENDIAN)
        buf.putShort(0x1234.toShort()) // TXID
        buf.put(0x81.toByte()) // QR=1, RD=1
        buf.put((if (adFlag) 0xA0 else 0x80).toByte()) // RA=1, AD optional, NOERROR
        buf.putShort(1) // QDCOUNT
        buf.putShort(1) // ANCOUNT
        buf.putShort(0)
        buf.putShort(0)
        for (l in labels) {
            buf.put(l.length.toByte())
            buf.put(l.toByteArray(Charsets.US_ASCII))
        }
        buf.put(0)
        buf.putShort(1) // QTYPE A
        buf.putShort(1) // QCLASS IN
        // Answer RR
        buf.putShort(0xC00C.toShort())
        buf.putShort(1) // TYPE A
        buf.putShort(1) // CLASS IN
        buf.putInt(120) // TTL
        buf.putShort(4) // RDLENGTH
        buf.put(ipBytes)
        return buf.array()
    }

    @Test
    fun upstreamZeroIpIsNotMisclassifiedAsDnsRebinding() {
        val resp = buildSimpleAResponse("ads.example.com", byteArrayOf(0, 0, 0, 0), adFlag = false)
        val meta = PacketUtils.extractAnswerMetadata(resp)
        assertTrue(meta.isUpstreamZeroBlocked)
        assertFalse(meta.hasPrivateOrLoopbackIp)
        assertEquals(listOf("0.0.0.0"), meta.resolvedIps)
    }

    @Test
    fun privateRouterIpTriggersTrueDnsRebindingAndDnssecAdIsRead() {
        val resp = buildSimpleAResponse("evil.example.com", byteArrayOf(192.toByte(), 168.toByte(), 1, 1), adFlag = true)
        val meta = PacketUtils.extractAnswerMetadata(resp)
        assertTrue(meta.hasPrivateOrLoopbackIp)
        assertFalse(meta.isUpstreamZeroBlocked)
        assertTrue(meta.dnssecAuthenticated)
        assertEquals(listOf("192.168.1.1"), meta.resolvedIps)
    }

    @Test
    fun dohFailoverChainAlwaysHasThreeUniqueEncryptedEndpoints() {
        val chain = DoHResolver.buildFailoverChain("https://dns.adguard-dns.com/dns-query")
        assertEquals(3, chain.size)
        assertEquals(3, chain.toSet().size)
        assertEquals("https://dns.adguard-dns.com/dns-query", chain[0])
    }

    @Test
    fun dnsCacheSupportsPositiveAndNegativeCaching() {
        DnsCache.clear()
        val query = byteArrayOf(
            0x44, 0x55, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x07, 'e'.code.toByte(), 'x'.code.toByte(), 'a'.code.toByte(),
            'm'.code.toByte(), 'p'.code.toByte(), 'l'.code.toByte(), 'e'.code.toByte(),
            0x03, 'c'.code.toByte(), 'o'.code.toByte(), 'm'.code.toByte(), 0x00,
            0x00, 0x01, 0x00, 0x01
        )
        val nxResp = PacketUtils.buildNxDomainResponse(query)
        val key = DnsCache.buildKey("example.com", query, "doh:test")
        DnsCache.put(key, nxResp)
        val cached = DnsCache.get(key, query)
        assertNotNull(cached)
        assertEquals(0x44.toByte(), cached!![0])
        assertEquals(0x55.toByte(), cached[1])
        assertEquals(3, cached[3].toInt() and 0x0F)
    }

    @Test
    fun threatBlocklistCategoriesAndWhitelistPrecedence() {
        val adHit = ThreatBlocklist.check(
            domain = "pagead2.googlesyndication.com",
            customBlocked = emptySet(),
            adBlockEnabled = true
        )
        assertTrue(adHit.blocked)
        assertEquals(BlockCategory.AD, adHit.category)

        val trackerHit = ThreatBlocklist.check(
            domain = "tracking.miui.com",
            customBlocked = emptySet(),
            adBlockEnabled = false,
            trackerBlockEnabled = true
        )
        assertTrue(trackerHit.blocked)
        assertEquals(BlockCategory.TRACKER, trackerHit.category)

        val familyHit = ThreatBlocklist.check(
            domain = "play.kubet.net",
            customBlocked = emptySet(),
            familySafeEnabled = true
        )
        assertTrue(familyHit.blocked)
        assertEquals(BlockCategory.FAMILY, familyHit.category)

        val kwHit = ThreatBlocklist.check(
            domain = "promo-casino-vip.com",
            customBlocked = setOf("kw:casino")
        )
        assertTrue(kwHit.blocked)
        assertEquals(BlockCategory.CUSTOM, kwHit.category)

        val whitelisted = ThreatBlocklist.check(
            domain = "pagead2.googlesyndication.com",
            customBlocked = setOf("googlesyndication.com"),
            customAllowed = setOf("googlesyndication.com"),
            adBlockEnabled = true
        )
        assertFalse(whitelisted.blocked)
    }

    @Test
    fun appUpdaterManifestAndSemverComparison() {
        assertTrue(AppUpdater.isNewerVersion("12.2", "12.1"))
        assertTrue(AppUpdater.isNewerVersion("12.10", "12.2"))
        assertFalse(AppUpdater.isNewerVersion("12.2", "12.2"))
        assertFalse(AppUpdater.isNewerVersion("12.1", "12.2"))

        val json = """
            {
              "version": "12.3",
              "mandatory": true,
              "apkUrl": "https://github.com/capri-07/SentinelDroid/releases/download/v12.3/SentinelDroid-v12.3.apk",
              "sha256Url": "https://github.com/capri-07/SentinelDroid/releases/download/v12.3/SentinelDroid-v12.3.apk.sha256",
              "releaseNotes": "Bản cập nhật bảo mật"
            }
        """.trimIndent()
        val parsed = AppUpdater.parseManifestJson(json, "12.2")
        assertNotNull(parsed)
        assertTrue(parsed!!.isUpdateAvailable)
        assertTrue(parsed.mandatory)
        assertEquals("12.3", parsed.latestVersion)

        val sameVer = AppUpdater.parseManifestJson(json, "12.3")
        assertNotNull(sameVer)
        assertFalse(sameVer!!.isUpdateAvailable)
    }
}
