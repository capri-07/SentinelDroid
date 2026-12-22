package com.sentineldroid.security.vpn

import java.nio.ByteBuffer
import java.nio.ByteOrder

data class ParsedDnsPacket(
    val srcIp: ByteArray,
    val dstIp: ByteArray,
    val srcPort: Int,
    val dstPort: Int,
    val dnsPayload: ByteArray,
    val domain: String,
    val txId: Int
)

object PacketUtils {
    private const val PROTO_UDP = 17
    private const val DNS_PORT = 53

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

        val srcPort = ((packet[ihl].toInt() and 0xFF) shl 8) or (packet[ihl + 1].toInt() and 0xFF)
        val dstPort = ((packet[ihl + 2].toInt() and 0xFF) shl 8) or (packet[ihl + 3].toInt() and 0xFF)
        if (dstPort != DNS_PORT) return null

        val udpLength = ((packet[ihl + 4].toInt() and 0xFF) shl 8) or (packet[ihl + 5].toInt() and 0xFF)
        val dnsOffset = ihl + 8
        val dnsLen = minOf(udpLength - 8, length - dnsOffset)
        if (dnsLen < 12) return null

        val dnsPayload = packet.copyOfRange(dnsOffset, dnsOffset + dnsLen)
        val txId = ((dnsPayload[0].toInt() and 0xFF) shl 8) or (dnsPayload[1].toInt() and 0xFF)
        val domain = extractQName(dnsPayload) ?: return null

        return ParsedDnsPacket(
            srcIp = srcIp,
            dstIp = dstIp,
            srcPort = srcPort,
            dstPort = dstPort,
            dnsPayload = dnsPayload,
            domain = domain,
            txId = txId
        )
    }

    private fun extractQName(dns: ByteArray): String? {
        if (dns.size < 13) return null
        var idx = 12
        val sb = StringBuilder()
        while (idx < dns.size) {
            val labelLen = dns[idx].toInt() and 0xFF
            if (labelLen == 0) break
            // Reject compression pointers in query section
            if ((labelLen and 0xC0) != 0) return null
            idx++
            if (idx + labelLen > dns.size) return null
            if (sb.isNotEmpty()) sb.append('.')
            for (i in 0 until labelLen) {
                sb.append((dns[idx + i].toInt() and 0xFF).toChar())
            }
            idx += labelLen
        }
        return sb.toString().lowercase().takeIf { it.isNotEmpty() }
    }

    /**
     * Builds an RFC-compliant DNS NXDOMAIN response reusing the original query section.
     */
    fun buildNxDomainResponse(query: ByteArray): ByteArray {
        val resp = query.copyOf()
        if (resp.size >= 12) {
            // QR=1 (response), Opcode=0, AA=0, TC=0, RD=1
            resp[2] = 0x81.toByte()
            // RA=1, Z=0, RCODE=3 (NXDOMAIN)
            resp[3] = 0x83.toByte()
            // ANCOUNT = 0, NSCOUNT = 0, ARCOUNT = 0
            resp[6] = 0; resp[7] = 0
            resp[8] = 0; resp[9] = 0
            resp[10] = 0; resp[11] = 0
        }
        return resp
    }

    /**
     * Wraps a DNS response payload into a valid IPv4 + UDP packet (swapping src/dst).
     */
    fun buildIpv4UdpPacket(req: ParsedDnsPacket, dnsResponse: ByteArray): ByteArray {
        val ipHeaderLen = 20
        val udpHeaderLen = 8
        val totalLen = ipHeaderLen + udpHeaderLen + dnsResponse.size
        val udpLen = udpHeaderLen + dnsResponse.size

        val buf = ByteBuffer.allocate(totalLen).order(ByteOrder.BIG_ENDIAN)
        // IPv4 header
        buf.put(0x45.toByte()) // Version 4, IHL 5
        buf.put(0x00.toByte()) // DSCP/ECN
        buf.putShort(totalLen.toShort())
        buf.putShort(0.toShort()) // Identification
        buf.putShort(0x4000.toShort()) // Don't Fragment
        buf.put(64.toByte()) // TTL
        buf.put(PROTO_UDP.toByte()) // Protocol UDP
        buf.putShort(0.toShort()) // Checksum placeholder
        buf.put(req.dstIp) // Source = original dest (10.215.173.2)
        buf.put(req.srcIp) // Dest = original source (10.215.173.1)

        // UDP header
        buf.putShort(req.dstPort.toShort()) // src port 53
        buf.putShort(req.srcPort.toShort()) // dst port client
        buf.putShort(udpLen.toShort())
        buf.putShort(0.toShort()) // UDP checksum optional for IPv4

        // DNS payload
        buf.put(dnsResponse)

        val arr = buf.array()
        val ipChecksum = computeIpChecksum(arr, ipHeaderLen)
        arr[10] = ((ipChecksum ushr 8) and 0xFF).toByte()
        arr[11] = (ipChecksum and 0xFF).toByte()
        return arr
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
}
