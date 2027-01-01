package com.makskbz.myvpnproject.vpn

import java.io.ByteArrayOutputStream
import java.net.Inet4Address
import java.net.Inet6Address
import java.net.InetAddress

/**
 * DnsWireCodec — VPN_KBZMAX v4.0 CIS-MAX
 *
 * Compact RFC 1035 DNS wire-format parser/builder for RFC 8484 binary DoH.
 * Supports arbitrary RR types (A, AAAA, HTTPS/SVCB for future ECH, TXT, etc.)
 * without requiring JSON translation or external dependencies.
 */
object DnsWireCodec {

    const val TYPE_A = 1
    const val TYPE_AAAA = 28
    const val TYPE_HTTPS = 65
    const val CLASS_IN = 1

    const val RCODE_NOERROR = 0
    const val RCODE_NXDOMAIN = 3

    private val LOCAL_SUFFIXES = listOf(
        ".localhost",
        ".local",
        ".localdomain",
        ".lan",
        ".home",
        ".home.arpa",
        ".corp",
        ".internal",
        ".intranet",
        ".private"
    )

    data class DnsQuestion(
        val txId: Int,
        val name: String,
        val qType: Int,
        val qClass: Int,
        val questionEndOffset: Int
    )

    data class DnsResponseMeta(
        val rcode: Int,
        val minTtlSeconds: Int,
        val addresses: List<InetAddress>
    )

    /**
     * Local/private domains that must be resolved via system DNS rather than
     * public DoH resolvers (routers, corporate intranets, mDNS, single-label).
     */
    fun isLocalDomain(host: String): Boolean {
        val norm = host.trim().trimEnd('.').lowercase()
        if (norm.isEmpty() || norm == "localhost" || !norm.contains('.')) return true
        return LOCAL_SUFFIXES.any { norm.endsWith(it) }
    }

    /**
     * Parses the first question of a raw RFC 1035 DNS query packet.
     */
    fun parseQuery(raw: ByteArray): DnsQuestion? {
        if (raw.size < 17) return null
        val txId = readU16(raw, 0)
        val qdCount = readU16(raw, 4)
        if (qdCount < 1) return null

        val nameRes = readName(raw, 12) ?: return null
        val (name, nextPos) = nameRes
        if (name.isEmpty() || nextPos + 4 > raw.size) return null

        val qType = readU16(raw, nextPos)
        val qClass = readU16(raw, nextPos + 2)
        return DnsQuestion(txId, name.lowercase(), qType, qClass, nextPos + 4)
    }

    /**
     * Builds a standard RFC 1035 binary DNS query (RD=1, QDCOUNT=1).
     */
    fun buildQuery(host: String, qType: Int, txId: Int = 0): ByteArray {
        val clean = host.trim().trimEnd('.')
        require(clean.isNotEmpty() && clean.length <= 253) { "Invalid DNS hostname: $host" }

        val out = ByteArrayOutputStream(64)
        // Header (12 bytes): ID, Flags(RD=1), QDCOUNT=1, AN/NS/AR=0
        writeU16(out, txId and 0xFFFF)
        writeU16(out, 0x0100)
        writeU16(out, 1)
        writeU16(out, 0)
        writeU16(out, 0)
        writeU16(out, 0)

        for (label in clean.split('.')) {
            val bytes = label.toByteArray(Charsets.US_ASCII)
            require(bytes.isNotEmpty() && bytes.size <= 63) { "Invalid DNS label in $host" }
            out.write(bytes.size)
            out.write(bytes)
        }
        out.write(0) // root terminator
        writeU16(out, qType)
        writeU16(out, CLASS_IN)
        return out.toByteArray()
    }

    /**
     * Appends an RFC 6891 OPT record carrying an RFC 7871 EDNS0 Client Subnet
     * (ECS, option code 8) IPv4 prefix onto a standard single-question query.
     *
     * Used for per-domain GeoDNS fixes (e.g., `*.rbxcdn.com` where authoritative
     * DNS returns an empty CNAME chain to RU resolvers, whereas an EU subnet
     * returns a directly reachable Akamai IP).
     *
     * Strips any pre-existing additional records after the question section so
     * the resulting packet contains exactly one clean OPT record (ARCOUNT=1).
     */
    fun withEdnsClientSubnet(
        rawQuery: ByteArray,
        ipv4Address: String,
        prefixLen: Int = 24
    ): ByteArray {
        val q = parseQuery(rawQuery) ?: return rawQuery
        val parts = ipv4Address.trim().split('.')
        if (parts.size != 4) return rawQuery
        val octets = ByteArray(4)
        for (i in 0..3) {
            val v = parts[i].toIntOrNull() ?: return rawQuery
            if (v !in 0..255) return rawQuery
            octets[i] = v.toByte()
        }
        val clampedPrefix = prefixLen.coerceIn(0, 32)
        val addrBytesCount = (clampedPrefix + 7) / 8
        val masked = ByteArray(addrBytesCount)
        for (i in 0 until addrBytesCount) {
            val bitsLeft = clampedPrefix - i * 8
            val mask = if (bitsLeft >= 8) 0xFF else (0xFF shl (8 - bitsLeft)) and 0xFF
            masked[i] = (octets[i].toInt() and mask).toByte()
        }

        // ECS option payload: FAMILY(2)=1 (IPv4) + SRC_PREFIX(1) + SCOPE_PREFIX(1)=0 + ADDR
        val ecsDataLen = 4 + addrBytesCount
        // OPT RDATA: OPTION_CODE(2)=8 + OPTION_LEN(2) + ECS_PAYLOAD
        val optRdLen = 4 + ecsDataLen

        val out = ByteArrayOutputStream(q.questionEndOffset + 11 + optRdLen)
        // Copy header + question only, setting ANCOUNT=0, NSCOUNT=0, ARCOUNT=1.
        out.write(rawQuery, 0, 6)
        writeU16(out, 0) // ANCOUNT
        writeU16(out, 0) // NSCOUNT
        writeU16(out, 1) // ARCOUNT = 1 (OPT)
        out.write(rawQuery, 12, q.questionEndOffset - 12)

        // OPT pseudo-RR (RFC 6891)
        out.write(0)               // NAME = root
        writeU16(out, 41)          // TYPE = OPT (41)
        writeU16(out, 1232)        // CLASS = UDP payload size
        writeU32(out, 0)           // EXTENDED-RCODE + VERSION + Z = 0
        writeU16(out, optRdLen)    // RDLENGTH
        writeU16(out, 8)           // OPTION-CODE = 8 (EDNS Client Subnet)
        writeU16(out, ecsDataLen)  // OPTION-LENGTH
        writeU16(out, 1)           // FAMILY = 1 (IPv4)
        out.write(clampedPrefix)   // SOURCE PREFIX-LENGTH
        out.write(0)               // SCOPE PREFIX-LENGTH
        out.write(masked)          // ADDRESS
        return out.toByteArray()
    }

    /**
     * Extracts RCODE, minimum answer TTL, and all A/AAAA InetAddresses from
     * a raw RFC 1035 DNS wire response.
     */
    fun parseResponseMeta(raw: ByteArray): DnsResponseMeta? {
        if (raw.size < 12) return null
        val flags = readU16(raw, 2)
        val rcode = flags and 0x0F
        val qdCount = readU16(raw, 4)
        val anCount = readU16(raw, 6)

        var pos = 12
        for (i in 0 until qdCount) {
            val q = readName(raw, pos) ?: return null
            pos = q.second + 4
            if (pos > raw.size) return null
        }

        val addrs = mutableListOf<InetAddress>()
        var minTtl = Int.MAX_VALUE

        for (i in 0 until anCount) {
            val rrName = readName(raw, pos) ?: break
            pos = rrName.second
            if (pos + 10 > raw.size) break
            val type = readU16(raw, pos)
            // class at pos+2..pos+3
            val ttl = readU32(raw, pos + 4)
            val rdLen = readU16(raw, pos + 8)
            pos += 10
            if (pos + rdLen > raw.size) break

            if (ttl < minTtl) minTtl = ttl
            if (type == TYPE_A && rdLen == 4) {
                try {
                    addrs.add(InetAddress.getByAddress(raw.copyOfRange(pos, pos + 4)))
                } catch (_: Exception) {}
            } else if (type == TYPE_AAAA && rdLen == 16) {
                try {
                    addrs.add(InetAddress.getByAddress(raw.copyOfRange(pos, pos + 16)))
                } catch (_: Exception) {}
            }
            pos += rdLen
        }

        val effectiveTtl = if (minTtl == Int.MAX_VALUE) 0 else minTtl
        return DnsResponseMeta(rcode, effectiveTtl, addrs)
    }

    /**
     * Clones a cached raw DNS wire response and rewrites its 16-bit TXID to
     * match the incoming client query.
     */
    fun patchTransactionId(response: ByteArray, txId: Int): ByteArray {
        val copy = response.copyOf()
        if (copy.size >= 2) {
            copy[0] = ((txId ushr 8) and 0xFF).toByte()
            copy[1] = (txId and 0xFF).toByte()
        }
        return copy
    }

    /**
     * Synthesizes an empty NOERROR response (ANCOUNT=0) echoing the original
     * question — used to suppress AAAA records on IPv4-only mobile networks.
     */
    fun buildEmptyNoErrorResponse(query: ByteArray): ByteArray? {
        val q = parseQuery(query) ?: return null
        val qLen = q.questionEndOffset - 12
        val out = ByteArray(12 + qLen)
        out[0] = query[0]
        out[1] = query[1]
        val rd = query[2].toInt() and 0x01
        out[2] = (0x80 or rd).toByte() // QR=1, RD echo
        out[3] = 0x80.toByte()         // RA=1, RCODE=0 (NOERROR)
        out[4] = 0x00; out[5] = 0x01   // QDCOUNT=1
        System.arraycopy(query, 12, out, 12, qLen)
        return out
    }

    /**
     * Builds a DNS response for local/intranet domains resolved via system DNS.
     */
    fun buildLocalAddressResponse(
        query: ByteArray,
        addresses: List<InetAddress>,
        ttlSeconds: Int = 60
    ): ByteArray? {
        val q = parseQuery(query) ?: return null
        val matching = addresses.filter {
            (q.qType == TYPE_A && it is Inet4Address) ||
            (q.qType == TYPE_AAAA && it is Inet6Address)
        }
        val out = ByteArrayOutputStream(128)
        out.write(query[0].toInt() and 0xFF)
        out.write(query[1].toInt() and 0xFF)
        val rd = query[2].toInt() and 0x01
        out.write(0x80 or rd)
        out.write(0x80) // RA=1, NOERROR
        writeU16(out, 1)
        writeU16(out, matching.size)
        writeU16(out, 0)
        writeU16(out, 0)
        out.write(query, 12, q.questionEndOffset - 12)

        for (addr in matching) {
            val rdata = addr.address
            writeU16(out, 0xC00C) // pointer to question QNAME at offset 12
            writeU16(out, if (addr is Inet4Address) TYPE_A else TYPE_AAAA)
            writeU16(out, CLASS_IN)
            writeU32(out, ttlSeconds)
            writeU16(out, rdata.size)
            out.write(rdata)
        }
        return out.toByteArray()
    }

    /**
     * Reads a DNS domain name starting at [offset], handling RFC 1035 compression
     * pointers safely with a hop limit to guard against pointer loops.
     */
    private fun readName(buf: ByteArray, offset: Int): Pair<String, Int>? {
        val labels = mutableListOf<String>()
        var pos = offset
        var endPos = -1
        var hops = 0

        while (pos < buf.size) {
            val len = buf[pos].toInt() and 0xFF
            if (len == 0) {
                if (endPos < 0) endPos = pos + 1
                break
            }
            if ((len and 0xC0) == 0xC0) {
                if (pos + 1 >= buf.size) return null
                if (++hops > 16) return null
                val ptr = ((len and 0x3F) shl 8) or (buf[pos + 1].toInt() and 0xFF)
                if (ptr >= buf.size) return null
                if (endPos < 0) endPos = pos + 2
                pos = ptr
                continue
            }
            if ((len and 0xC0) != 0) return null
            pos += 1
            if (pos + len > buf.size) return null
            labels.add(String(buf, pos, len, Charsets.US_ASCII))
            pos += len
        }

        if (endPos < 0) return null
        return Pair(labels.joinToString("."), endPos)
    }

    private fun readU16(buf: ByteArray, off: Int): Int =
        ((buf[off].toInt() and 0xFF) shl 8) or (buf[off + 1].toInt() and 0xFF)

    private fun readU32(buf: ByteArray, off: Int): Int =
        ((buf[off].toInt() and 0xFF) shl 24) or
            ((buf[off + 1].toInt() and 0xFF) shl 16) or
            ((buf[off + 2].toInt() and 0xFF) shl 8) or
            (buf[off + 3].toInt() and 0xFF)

    private fun writeU16(out: ByteArrayOutputStream, v: Int) {
        out.write((v ushr 8) and 0xFF)
        out.write(v and 0xFF)
    }

    private fun writeU32(out: ByteArrayOutputStream, v: Int) {
        out.write((v ushr 24) and 0xFF)
        out.write((v ushr 16) and 0xFF)
        out.write((v ushr 8) and 0xFF)
        out.write(v and 0xFF)
    }
}
