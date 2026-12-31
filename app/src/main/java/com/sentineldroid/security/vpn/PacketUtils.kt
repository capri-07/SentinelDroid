package com.sentineldroid.security.vpn

import java.net.InetAddress
import java.nio.ByteBuffer
import java.nio.ByteOrder

data class ParsedDnsPacket(
    val ipVersion: Int,
    val srcIp: ByteArray,
    val dstIp: ByteArray,
    val srcPort: Int,
    val dstPort: Int,
    val dnsPayload: ByteArray,
    val domain: String,
    val qtype: Int,
    val txId: Int
)

data class DnsAnswerMetadata(
    val cnameTargets: List<String> = emptyList(),
    val resolvedIps: List<String> = emptyList(),
    val hasPrivateOrLoopbackIp: Boolean = false,
    val isUpstreamZeroBlocked: Boolean = false,
    val dnssecAuthenticated: Boolean = false,
    val rcode: Int = 0
)

object PacketUtils {
    private const val PROTO_UDP = 17
    private const val DNS_PORT = 53
    private const val IPV6_HEADER_LEN = 40
    private const val MAX_COMPRESSION_JUMPS = 24
    const val QTYPE_ANY = 255

    /**
     * Parses either an IPv4 or IPv6 UDP DNS query packet destined to port 53.
     */
    fun parseDnsPacket(packet: ByteArray, length: Int): ParsedDnsPacket? {
        if (length < 28) return null
        return when ((packet[0].toInt() ushr 4) and 0x0F) {
            4 -> parseIpv4UdpDns(packet, length)
            6 -> parseIpv6UdpDns(packet, length)
            else -> null
        }
    }

    fun parseIpv4UdpDns(packet: ByteArray, length: Int): ParsedDnsPacket? {
        if (length < 28) return null
        val version = (packet[0].toInt() ushr 4) and 0x0F
        if (version != 4) return null

        val ihl = (packet[0].toInt() and 0x0F) * 4
        if (ihl < 20 || length < ihl + 8) return null

        val protocol = packet[9].toInt() and 0xFF
        if (protocol != PROTO_UDP) return null

        val srcIp = packet.copyOfRange(12, 16)
        val dstIp = packet.copyOfRange(16, 20)
        return parseUdpAndDns(
            ipVersion = 4,
            srcIp = srcIp,
            dstIp = dstIp,
            packet = packet,
            udpOffset = ihl,
            length = length
        )
    }

    fun parseIpv6UdpDns(packet: ByteArray, length: Int): ParsedDnsPacket? {
        if (length < IPV6_HEADER_LEN + 20) return null
        val version = (packet[0].toInt() ushr 4) and 0x0F
        if (version != 6) return null

        val nextHeader = packet[6].toInt() and 0xFF
        if (nextHeader != PROTO_UDP) return null

        val srcIp = packet.copyOfRange(8, 24)
        val dstIp = packet.copyOfRange(24, 40)
        return parseUdpAndDns(
            ipVersion = 6,
            srcIp = srcIp,
            dstIp = dstIp,
            packet = packet,
            udpOffset = IPV6_HEADER_LEN,
            length = length
        )
    }

    private fun parseUdpAndDns(
        ipVersion: Int,
        srcIp: ByteArray,
        dstIp: ByteArray,
        packet: ByteArray,
        udpOffset: Int,
        length: Int
    ): ParsedDnsPacket? {
        val srcPort = readU16(packet, udpOffset)
        val dstPort = readU16(packet, udpOffset + 2)
        if (dstPort != DNS_PORT) return null

        val udpLength = readU16(packet, udpOffset + 4)
        val dnsOffset = udpOffset + 8
        val dnsLen = minOf(udpLength - 8, length - dnsOffset)
        if (dnsLen < 12) return null

        val dnsPayload = packet.copyOfRange(dnsOffset, dnsOffset + dnsLen)
        val txId = readU16(dnsPayload, 0)
        val (domain, qtype) = extractQuestion(dnsPayload) ?: return null

        return ParsedDnsPacket(
            ipVersion = ipVersion,
            srcIp = srcIp,
            dstIp = dstIp,
            srcPort = srcPort,
            dstPort = dstPort,
            dnsPayload = dnsPayload,
            domain = domain,
            qtype = qtype,
            txId = txId
        )
    }

    fun qtypeLabel(qtype: Int): String = when (qtype) {
        1 -> "A"
        2 -> "NS"
        5 -> "CNAME"
        6 -> "SOA"
        12 -> "PTR"
        15 -> "MX"
        16 -> "TXT"
        28 -> "AAAA"
        33 -> "SRV"
        64 -> "SVCB"
        65 -> "HTTPS"
        255 -> "ANY"
        else -> if (qtype > 0) "T$qtype" else "DNS"
    }

    private fun extractQuestion(dns: ByteArray): Pair<String, Int>? {
        if (dns.size < 17) return null
        var idx = 12
        val sb = StringBuilder()
        while (idx < dns.size) {
            val labelLen = dns[idx].toInt() and 0xFF
            if (labelLen == 0) {
                idx++
                break
            }
            if ((labelLen and 0xC0) != 0) return null
            idx++
            if (idx + labelLen > dns.size) return null
            if (sb.isNotEmpty()) sb.append('.')
            for (i in 0 until labelLen) {
                sb.append((dns[idx + i].toInt() and 0xFF).toChar())
            }
            idx += labelLen
        }
        val domain = sb.toString().lowercase().takeIf { it.isNotEmpty() } ?: return null
        val qtype = if (idx + 2 <= dns.size) readU16(dns, idx) else 1
        return domain to qtype
    }

    private fun findFirstQuestionEnd(dns: ByteArray): Int {
        if (dns.size < 17) return -1
        var idx = 12
        while (idx < dns.size) {
            val len = dns[idx].toInt() and 0xFF
            if (len == 0) {
                val end = idx + 1 + 4
                return if (end <= dns.size) end else -1
            }
            if ((len and 0xC0) != 0) return -1
            idx += 1 + len
        }
        return -1
    }

    /**
     * Builds an RFC-clean DNS NXDOMAIN response stripped of trailing EDNS0 records.
     */
    fun buildNxDomainResponse(query: ByteArray): ByteArray {
        val qEnd = findFirstQuestionEnd(query)
        val resp = if (qEnd > 12) query.copyOfRange(0, qEnd) else query.copyOf()
        if (resp.size >= 12) {
            resp[2] = 0x81.toByte()
            resp[3] = 0x83.toByte() // RA=1, RCODE=3 (NXDOMAIN)
            resp[4] = 0; resp[5] = 1
            resp[6] = 0; resp[7] = 0
            resp[8] = 0; resp[9] = 0
            resp[10] = 0; resp[11] = 0
        }
        return resp
    }

    /**
     * Builds an immediate DNS SERVFAIL response (RCODE=2) used in DoH Strict Mode
     * when all encrypted upstreams and stale cache are unavailable.
     */
    fun buildServFailResponse(query: ByteArray): ByteArray {
        val qEnd = findFirstQuestionEnd(query)
        val resp = if (qEnd > 12) query.copyOfRange(0, qEnd) else query.copyOf()
        if (resp.size >= 12) {
            resp[2] = 0x81.toByte()
            resp[3] = 0x82.toByte() // RA=1, RCODE=2 (SERVFAIL)
            resp[4] = 0; resp[5] = 1
            resp[6] = 0; resp[7] = 0
            resp[8] = 0; resp[9] = 0
            resp[10] = 0; resp[11] = 0
        }
        return resp
    }

    /**
     * Builds a clean DNS REFUSED response (RCODE=5) for blocked query types like ANY (255).
     */
    fun buildRefusedResponse(query: ByteArray): ByteArray {
        val qEnd = findFirstQuestionEnd(query)
        val resp = if (qEnd > 12) query.copyOfRange(0, qEnd) else query.copyOf()
        if (resp.size >= 12) {
            resp[2] = 0x81.toByte()
            resp[3] = 0x85.toByte() // RA=1, RCODE=5 (REFUSED)
            resp[4] = 0; resp[5] = 1
            resp[6] = 0; resp[7] = 0
            resp[8] = 0; resp[9] = 0
            resp[10] = 0; resp[11] = 0
        }
        return resp
    }

    /**
     * Builds a fast Zero-IP response (0.0.0.0 for A, :: for AAAA, or NODATA for SVCB/HTTPS)
     * so browsers and WebViews close ad sockets immediately without retry timeouts.
     */
    fun buildZeroIpResponse(query: ByteArray, qtype: Int): ByteArray {
        val qEnd = findFirstQuestionEnd(query)
        if (qEnd <= 12) return buildNxDomainResponse(query)

        if (qtype != 1 && qtype != 28) {
            val nodata = query.copyOfRange(0, qEnd)
            nodata[2] = 0x81.toByte()
            nodata[3] = 0x80.toByte() // NOERROR, 0 answers
            nodata[4] = 0; nodata[5] = 1
            nodata[6] = 0; nodata[7] = 0
            nodata[8] = 0; nodata[9] = 0
            nodata[10] = 0; nodata[11] = 0
            return nodata
        }

        val rdataLen = if (qtype == 1) 4 else 16
        val buf = ByteBuffer.allocate(qEnd + 12 + rdataLen).order(ByteOrder.BIG_ENDIAN)
        buf.put(query, 0, qEnd)
        buf.put(2, 0x81.toByte())
        buf.put(3, 0x80.toByte()) // NOERROR
        buf.putShort(4, 1.toShort()) // QDCOUNT = 1
        buf.putShort(6, 1.toShort()) // ANCOUNT = 1
        buf.putShort(8, 0.toShort())
        buf.putShort(10, 0.toShort())

        buf.position(qEnd)
        buf.putShort(0xC00C.toShort()) // Pointer to QNAME at offset 12
        buf.putShort(qtype.toShort())
        buf.putShort(1.toShort()) // CLASS IN
        buf.putInt(60) // TTL 60s
        buf.putShort(rdataLen.toShort())
        repeat(rdataLen) { buf.put(0.toByte()) }
        return buf.array()
    }

    /**
     * Inspects DNS response Answer records to:
     * 1. Unmask CNAME cloaking chains.
     * 2. Detect true DNS Rebinding (private/loopback/link-local/CGNAT IPs) WITHOUT
     *    false-positiving on upstream AdGuard/Cloudflare 0.0.0.0 or :: sinkhole blocks.
     * 3. Extract DNSSEC Authenticated Data (AD) flag and resolved IPv4/IPv6 addresses.
     */
    fun extractAnswerMetadata(response: ByteArray): DnsAnswerMetadata {
        if (response.size < 12) return DnsAnswerMetadata()
        val flagsLo = response[3].toInt() and 0xFF
        val dnssecAd = (flagsLo and 0x20) != 0
        val rcode = flagsLo and 0x0F
        val qdCount = readU16(response, 4)
        val anCount = readU16(response, 6)
        if (anCount <= 0) {
            return DnsAnswerMetadata(dnssecAuthenticated = dnssecAd, rcode = rcode)
        }

        var offset = 12
        for (i in 0 until minOf(qdCount, 8)) {
            val next = skipDnsName(response, offset) ?: return DnsAnswerMetadata(
                dnssecAuthenticated = dnssecAd,
                rcode = rcode
            )
            offset = next + 4
            if (offset > response.size) {
                return DnsAnswerMetadata(dnssecAuthenticated = dnssecAd, rcode = rcode)
            }
        }

        val cnames = mutableListOf<String>()
        val ips = mutableListOf<String>()
        var hasPrivateIp = false
        var hasUnspecifiedZeroIp = false

        for (i in 0 until minOf(anCount, 24)) {
            val next = skipDnsName(response, offset) ?: break
            offset = next
            if (offset + 10 > response.size) break
            val rrType = readU16(response, offset)
            val rdLen = readU16(response, offset + 8)
            val rdataOffset = offset + 10
            if (rdLen < 0 || rdataOffset + rdLen > response.size) break

            when (rrType) {
                5 -> { // CNAME
                    decodeDnsName(response, rdataOffset)?.let { target ->
                        if (target.isNotEmpty() && cnames.size < 8) cnames.add(target)
                    }
                }
                1 -> { // A (IPv4)
                    if (rdLen == 4) {
                        val b0 = response[rdataOffset].toInt() and 0xFF
                        val b1 = response[rdataOffset + 1].toInt() and 0xFF
                        val b2 = response[rdataOffset + 2].toInt() and 0xFF
                        val b3 = response[rdataOffset + 3].toInt() and 0xFF
                        if (ips.size < 4) ips.add("$b0.$b1.$b2.$b3")
                        if (b0 == 0 && b1 == 0 && b2 == 0 && b3 == 0) {
                            hasUnspecifiedZeroIp = true
                        } else if (isPrivateOrRebindIpv4(b0, b1)) {
                            hasPrivateIp = true
                        }
                    }
                }
                28 -> { // AAAA (IPv6)
                    if (rdLen == 16) {
                        if (ips.size < 4) {
                            try {
                                val addrBytes = response.copyOfRange(rdataOffset, rdataOffset + 16)
                                ips.add(InetAddress.getByAddress(addrBytes).hostAddress ?: "::")
                            } catch (_: Exception) {
                            }
                        }
                        if (isAllZeroIpv6(response, rdataOffset)) {
                            hasUnspecifiedZeroIp = true
                        } else if (isPrivateOrRebindIpv6(response, rdataOffset)) {
                            hasPrivateIp = true
                        }
                    }
                }
            }
            offset = rdataOffset + rdLen
        }

        return DnsAnswerMetadata(
            cnameTargets = cnames,
            resolvedIps = ips,
            hasPrivateOrLoopbackIp = hasPrivateIp,
            isUpstreamZeroBlocked = hasUnspecifiedZeroIp && !hasPrivateIp,
            dnssecAuthenticated = dnssecAd,
            rcode = rcode
        )
    }

    private fun isPrivateOrRebindIpv4(b0: Int, b1: Int): Boolean {
        return b0 == 10 ||
            b0 == 127 ||
            (b0 == 172 && b1 in 16..31) ||
            (b0 == 192 && b1 == 168) ||
            (b0 == 169 && b1 == 254) ||
            (b0 == 100 && b1 in 64..127)
    }

    private fun isAllZeroIpv6(buf: ByteArray, off: Int): Boolean {
        for (i in 0 until 16) {
            if (buf[off + i].toInt() != 0) return false
        }
        return true
    }

    private fun isPrivateOrRebindIpv6(buf: ByteArray, off: Int): Boolean {
        val b0 = buf[off].toInt() and 0xFF
        val b1 = buf[off + 1].toInt() and 0xFF
        // Unique Local fc00::/7 or Link-Local fe80::/10
        if ((b0 and 0xFE) == 0xFC) return true
        if (b0 == 0xFE && (b1 and 0xC0) == 0x80) return true
        // All-zeros first 10 bytes: ::1 loopback or ::ffff:a.b.c.d IPv4-mapped
        var first10Zero = true
        for (i in 0 until 10) {
            if (buf[off + i].toInt() != 0) {
                first10Zero = false
                break
            }
        }
        if (first10Zero) {
            val b10 = buf[off + 10].toInt() and 0xFF
            val b11 = buf[off + 11].toInt() and 0xFF
            if (b10 == 0xFF && b11 == 0xFF) {
                val v4b0 = buf[off + 12].toInt() and 0xFF
                val v4b1 = buf[off + 13].toInt() and 0xFF
                return isPrivateOrRebindIpv4(v4b0, v4b1)
            }
            if (b10 == 0 && b11 == 0 &&
                buf[off + 12].toInt() == 0 &&
                buf[off + 13].toInt() == 0 &&
                buf[off + 14].toInt() == 0 &&
                (buf[off + 15].toInt() and 0xFF) == 1
            ) {
                return true // ::1 loopback
            }
        }
        return false
    }

    private fun skipDnsName(packet: ByteArray, startOffset: Int): Int? {
        var offset = startOffset
        var jumps = 0
        while (offset < packet.size && jumps < MAX_COMPRESSION_JUMPS) {
            val len = packet[offset].toInt() and 0xFF
            if (len == 0) return offset + 1
            if ((len and 0xC0) == 0xC0) {
                return if (offset + 2 <= packet.size) offset + 2 else null
            }
            if ((len and 0xC0) != 0) return null
            offset += 1 + len
            jumps++
        }
        return null
    }

    private fun decodeDnsName(packet: ByteArray, startOffset: Int): String? {
        var offset = startOffset
        var jumps = 0
        val sb = StringBuilder()
        while (offset < packet.size && jumps < MAX_COMPRESSION_JUMPS) {
            val len = packet[offset].toInt() and 0xFF
            if (len == 0) break
            if ((len and 0xC0) == 0xC0) {
                if (offset + 2 > packet.size) return null
                val ptr = ((len and 0x3F) shl 8) or (packet[offset + 1].toInt() and 0xFF)
                if (ptr >= packet.size || ptr < 12) return null
                offset = ptr
                jumps++
                continue
            }
            if ((len and 0xC0) != 0) return null
            offset++
            if (offset + len > packet.size) return null
            if (sb.isNotEmpty()) sb.append('.')
            for (i in 0 until len) {
                sb.append((packet[offset + i].toInt() and 0xFF).toChar())
            }
            offset += len
            jumps++
        }
        return sb.toString().lowercase().trimEnd('.')
    }

    /**
     * Builds a valid IPv4 or IPv6 UDP reply packet swapping client/server addresses and ports.
     */
    fun buildUdpReplyPacket(req: ParsedDnsPacket, dnsResponse: ByteArray): ByteArray {
        return if (req.ipVersion == 6) {
            buildIpv6UdpPacket(req, dnsResponse)
        } else {
            buildIpv4UdpPacket(req, dnsResponse)
        }
    }

    fun buildIpv4UdpPacket(req: ParsedDnsPacket, dnsResponse: ByteArray): ByteArray {
        val ipHeaderLen = 20
        val udpHeaderLen = 8
        val totalLen = ipHeaderLen + udpHeaderLen + dnsResponse.size
        val udpLen = udpHeaderLen + dnsResponse.size

        val buf = ByteBuffer.allocate(totalLen).order(ByteOrder.BIG_ENDIAN)
        buf.put(0x45.toByte())
        buf.put(0x00.toByte())
        buf.putShort(totalLen.toShort())
        buf.putShort(0.toShort())
        buf.putShort(0x4000.toShort())
        buf.put(64.toByte())
        buf.put(PROTO_UDP.toByte())
        buf.putShort(0.toShort())
        buf.put(req.dstIp)
        buf.put(req.srcIp)

        buf.putShort(req.dstPort.toShort())
        buf.putShort(req.srcPort.toShort())
        buf.putShort(udpLen.toShort())
        buf.putShort(0.toShort())
        buf.put(dnsResponse)

        val arr = buf.array()
        val ipChecksum = computeIpChecksum(arr, ipHeaderLen)
        arr[10] = ((ipChecksum ushr 8) and 0xFF).toByte()
        arr[11] = (ipChecksum and 0xFF).toByte()
        return arr
    }

    fun buildIpv6UdpPacket(req: ParsedDnsPacket, dnsResponse: ByteArray): ByteArray {
        val udpLen = 8 + dnsResponse.size
        val totalLen = IPV6_HEADER_LEN + udpLen

        val buf = ByteBuffer.allocate(totalLen).order(ByteOrder.BIG_ENDIAN)
        buf.putInt(0x60000000)
        buf.putShort(udpLen.toShort())
        buf.put(PROTO_UDP.toByte())
        buf.put(64.toByte())
        buf.put(req.dstIp)
        buf.put(req.srcIp)

        buf.putShort(req.dstPort.toShort())
        buf.putShort(req.srcPort.toShort())
        buf.putShort(udpLen.toShort())
        buf.putShort(0.toShort())
        buf.put(dnsResponse)

        val arr = buf.array()
        val udpChecksum = computeIpv6UdpChecksum(req.dstIp, req.srcIp, arr, IPV6_HEADER_LEN, udpLen)
        arr[46] = ((udpChecksum ushr 8) and 0xFF).toByte()
        arr[47] = (udpChecksum and 0xFF).toByte()
        return arr
    }

    private fun computeIpv6UdpChecksum(
        srcIp: ByteArray,
        dstIp: ByteArray,
        packet: ByteArray,
        udpOffset: Int,
        udpLen: Int
    ): Int {
        var sum = 0
        var i = 0
        while (i < 16) {
            sum += ((srcIp[i].toInt() and 0xFF) shl 8) or (srcIp[i + 1].toInt() and 0xFF)
            sum += ((dstIp[i].toInt() and 0xFF) shl 8) or (dstIp[i + 1].toInt() and 0xFF)
            i += 2
        }
        sum += (udpLen ushr 16) and 0xFFFF
        sum += udpLen and 0xFFFF
        sum += PROTO_UDP

        var pos = udpOffset
        val end = udpOffset + udpLen
        while (pos + 1 < end) {
            sum += ((packet[pos].toInt() and 0xFF) shl 8) or (packet[pos + 1].toInt() and 0xFF)
            pos += 2
        }
        if (pos < end) {
            sum += (packet[pos].toInt() and 0xFF) shl 8
        }
        while ((sum ushr 16) != 0) {
            sum = (sum and 0xFFFF) + (sum ushr 16)
        }
        val csum = sum.inv() and 0xFFFF
        return if (csum == 0) 0xFFFF else csum
    }

    private fun computeIpChecksum(header: ByteArray, length: Int): Int {
        var sum = 0
        var i = 0
        while (i < length) {
            val word = ((header[i].toInt() and 0xFF) shl 8) or (header[i + 1].toInt() and 0xFF)
            sum += word
            i += 2
        }
        while ((sum ushr 16) != 0) {
            sum = (sum and 0xFFFF) + (sum ushr 16)
        }
        return sum.inv() and 0xFFFF
    }

    private fun readU16(buf: ByteArray, offset: Int): Int {
        return ((buf[offset].toInt() and 0xFF) shl 8) or (buf[offset + 1].toInt() and 0xFF)
    }
}
