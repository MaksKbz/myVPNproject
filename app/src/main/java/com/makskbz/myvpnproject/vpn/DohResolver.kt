package com.makskbz.myvpnproject.vpn

import android.net.VpnService
import android.util.Log
import java.io.BufferedInputStream
import java.io.ByteArrayOutputStream
import java.io.EOFException
import java.io.File
import java.io.IOException
import java.io.InputStream
import java.io.OutputStream
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.net.UnknownHostException
import java.util.concurrent.CompletableFuture
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.ConcurrentLinkedDeque
import java.util.concurrent.atomic.AtomicInteger
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory

/**
 * DohResolver — VPN_KBZMAX v4.0 CIS-MAX
 *
 * Full binary RFC 8484 DNS-over-HTTPS client using only Android standard SDK
 * (zero external dependencies):
 *   - POST /dns-query (application/dns-message) directly to DoH provider IPs
 *     (no SNI leak — RFC 6066 forbids SNI for IP literals; cert validated via IP SAN).
 *   - Persistent HTTP/1.1 keep-alive TLS socket pool per provider (up to 4 idle sockets)
 *     protected with VpnService.protect() so DoH never loops into TUN.
 *   - In-flight query deduplication so parallel lookups for the same (host, qtype)
 *     share one upstream request.
 *   - TTL-aware wire cache (30s..3600s, negative NXDOMAIN cache 30s, bounded 2048 entries).
 *   - Circuit-breaker per provider (3 consecutive failures -> skip for 5 minutes).
 *   - Automatic bypass of local/private domains (.local, .lan, .home, localhost) to system DNS.
 *   - Transparent passthrough for all RR types (A, AAAA, HTTPS/SVCB for future ECH, etc.).
 */
object DohResolver {

    private const val TAG = "DohResolver"
    private const val HTTPS_PORT = 443
    private const val CONNECT_TIMEOUT_MS = 2500
    private const val READ_TIMEOUT_MS = 2500
    private const val MAX_IDLE_PER_PROVIDER = 4
    private const val MAX_RESPONSE_BYTES = 65535
    private const val MAX_CACHE_ENTRIES = 2048

    private const val MIN_TTL_MS = 30_000L
    private const val MAX_TTL_MS = 3_600_000L
    private const val NEGATIVE_TTL_MS = 30_000L

    private const val FAILURES_TO_SKIP = 3
    private const val SKIP_PROVIDER_MS = 300_000L
    private const val STALE_GRACE_MS = 1_800_000L // 30 min stale-cache grace on network handoff

    data class DohProvider(
        val name: String,
        val ip: String,
        val path: String = "/dns-query",
        val supportsEcs: Boolean = false
    )

    // v4.5 CIS-MAX: ECS-enabled resolvers MUST go first for local anti-DPI!
    // Because traffic exits directly from RU/CIS, EDNS Client Subnet ensures
    // GeoDNS returns local RU/CIS CDN edges instead of foreign PoPs that hit
    // the 16 KB TSPU freeze (Google 8.8.8.8 + Quad9 ECS 9.9.9.11).
    private val PROVIDERS = listOf(
        DohProvider("Google-ECS", "8.8.8.8",      supportsEcs = true),
        DohProvider("Quad9-ECS",  "9.9.9.11",     supportsEcs = true),
        DohProvider("AdGuard",    "94.140.14.14", supportsEcs = false),
        DohProvider("Cloudflare", "1.1.1.1",      supportsEcs = false)
    )

    // Per-domain EDNS Client Subnet overrides (e.g., Roblox rbxcdn.com returns
    // empty CNAME chains to RU resolvers, while an EU ECS prefix yields a fast
    // directly reachable Akamai edge IP).
    private val DOMAIN_ECS_OVERRIDES: Map<String, Pair<String, Int>> = mapOf(
        "rbxcdn.com" to Pair("95.216.0.0", 24)
    )

    fun providersList(): List<DohProvider> = PROVIDERS

    fun findEcsOverride(host: String): Pair<String, Int>? {
        val norm = host.trim().trimEnd('.').lowercase()
        for ((suffix, ecs) in DOMAIN_ECS_OVERRIDES) {
            if (norm == suffix || norm.endsWith(".$suffix")) return ecs
        }
        return null
    }

    private class PooledConn(
        val rawSocket: Socket,
        val tlsSocket: SSLSocket,
        val input: BufferedInputStream,
        val output: OutputStream
    ) {
        fun closeQuietly() {
            try { tlsSocket.close() } catch (_: Exception) {}
            try { rawSocket.close() } catch (_: Exception) {}
        }
    }

    private data class WireCacheEntry(
        val wireResponse: ByteArray,
        val expiresAtMs: Long
    )

    @Volatile private var vpnServiceRef: VpnService? = null

    private val pools = ConcurrentHashMap<String, ConcurrentLinkedDeque<PooledConn>>()
    private val failureCounts = ConcurrentHashMap<String, AtomicInteger>()
    private val skipUntilMs = ConcurrentHashMap<String, Long>()

    private val wireCache = ConcurrentHashMap<String, WireCacheEntry>()
    private val inflight = ConcurrentHashMap<String, CompletableFuture<ByteArray?>>()

    private val ipLiteralRegex = Regex("""^\d{1,3}(\.\d{1,3}){3}$""")

    fun init(cacheDir: File? = null) {
        Log.i(TAG, "DohResolver v4.5 ready (ECS-first RFC 8484 binary POST + stale-cache + keep-alive pool)")
    }

    /**
     * Attaches active VpnService so outbound DoH sockets call protect() before connect().
     * Pass null when VPN stops to close idle connections cleanly.
     */
    fun attachVpnService(service: VpnService?) {
        vpnServiceRef = service
        if (service == null) {
            closeAllIdle()
        }
    }

    fun closeAllIdle() {
        for (deque in pools.values) {
            while (true) {
                val conn = deque.pollFirst() ?: break
                conn.closeQuietly()
            }
        }
    }

    fun clearCache() {
        wireCache.clear()
        failureCounts.clear()
        skipUntilMs.clear()
    }

    /**
     * Probes a single DoH provider for diagnostics, returning (ok, rttMs).
     */
    fun probeProvider(provider: DohProvider, host: String = "www.youtube.com"): Pair<Boolean, Long> {
        val start = System.currentTimeMillis()
        return try {
            val q = DnsWireCodec.buildQuery(host, DnsWireCodec.TYPE_A, 0)
            val resp = sendWirePost(provider, q)
            val meta = DnsWireCodec.parseResponseMeta(resp)
            val ok = meta != null && meta.rcode == DnsWireCodec.RCODE_NOERROR && meta.addresses.isNotEmpty()
            Pair(ok, System.currentTimeMillis() - start)
        } catch (_: Exception) {
            Pair(false, System.currentTimeMillis() - start)
        }
    }

    /**
     * Resolves a raw RFC 1035 DNS wire query via RFC 8484 binary DoH.
     * Preserves exact wire format for any RR type (A, AAAA, HTTPS/SVCB, TXT, ...).
     *
     * When [ipv6Enabled] is false, AAAA queries get an immediate empty NOERROR
     * response so apps never stall on unreachable IPv6 destinations.
     */
    fun resolveWire(rawQuery: ByteArray, ipv6Enabled: Boolean = true): ByteArray? {
        val question = DnsWireCodec.parseQuery(rawQuery) ?: return null

        // Suppress AAAA on IPv4-only networks to eliminate dead Happy-Eyeballs delays.
        if (!ipv6Enabled && question.qType == DnsWireCodec.TYPE_AAAA) {
            return DnsWireCodec.buildEmptyNoErrorResponse(rawQuery)
        }

        // Local/intranet domains go directly to system resolver.
        if (DnsWireCodec.isLocalDomain(question.name)) {
            return resolveLocalViaSystem(rawQuery, question.name)
        }

        val cacheKey = "${question.name}|${question.qType}|${question.qClass}"
        val now = System.currentTimeMillis()
        val cached = wireCache[cacheKey]
        if (cached != null && now < cached.expiresAtMs) {
            return DnsWireCodec.patchTransactionId(cached.wireResponse, question.txId)
        }
        val staleFallback = if (cached != null && now < cached.expiresAtMs + STALE_GRACE_MS) {
            cached.wireResponse
        } else null

        // In-flight deduplication: concurrent queries for the same (name, type) share one upstream call.
        val newFuture = CompletableFuture<ByteArray?>()
        val existing = inflight.putIfAbsent(cacheKey, newFuture)
        if (existing != null) {
            val shared = try { existing.get() } catch (_: Exception) { null }
            return (shared ?: staleFallback)?.let { DnsWireCodec.patchTransactionId(it, question.txId) }
        }

        return try {
            val baseQuery = DnsWireCodec.patchTransactionId(rawQuery, 0)
            val ecsOverride = findEcsOverride(question.name)
            val wireToSend = if (ecsOverride != null) {
                DnsWireCodec.withEdnsClientSubnet(baseQuery, ecsOverride.first, ecsOverride.second)
            } else {
                baseQuery
            }
            val response = queryProvidersWithCircuitBreaker(wireToSend, preferEcsOnly = ecsOverride != null)
            if (response != null) {
                val meta = DnsWireCodec.parseResponseMeta(response)
                if (meta != null && (meta.rcode == DnsWireCodec.RCODE_NOERROR || meta.rcode == DnsWireCodec.RCODE_NXDOMAIN)) {
                    val ttlMs = if (meta.rcode == DnsWireCodec.RCODE_NXDOMAIN || meta.minTtlSeconds <= 0) {
                        NEGATIVE_TTL_MS
                    } else {
                        (meta.minTtlSeconds * 1000L).coerceIn(MIN_TTL_MS, MAX_TTL_MS)
                    }
                    putCache(cacheKey, WireCacheEntry(response, System.currentTimeMillis() + ttlMs))
                }
            } else if (staleFallback != null) {
                Log.w(TAG, "DoH temporarily unreachable for ${question.name}; serving stale DoH cache")
            }
            val finalResp = response ?: staleFallback
            newFuture.complete(finalResp)
            finalResp?.let { DnsWireCodec.patchTransactionId(it, question.txId) }
        } catch (e: Exception) {
            newFuture.complete(staleFallback)
            Log.w(TAG, "resolveWire failed for ${question.name}: ${e.message}")
            staleFallback?.let { DnsWireCodec.patchTransactionId(it, question.txId) }
        } finally {
            inflight.remove(cacheKey, newFuture)
        }
    }

    /**
     * Resolves a hostname to IPv4 (+ IPv6) addresses via binary DoH, falling back
     * to system DNS if all DoH providers fail. Backwards-compatible API.
     */
    fun resolve(host: String): List<InetAddress> {
        if (isLiteralIp(host)) {
            return try { listOf(InetAddress.getByName(host)) } catch (_: Exception) { emptyList() }
        }
        if (DnsWireCodec.isLocalDomain(host)) {
            return resolveSystem(host)
        }

        val result = mutableListOf<InetAddress>()
        try {
            val q4 = DnsWireCodec.buildQuery(host, DnsWireCodec.TYPE_A, 1)
            val r4 = resolveWire(q4, ipv6Enabled = true)
            if (r4 != null) {
                DnsWireCodec.parseResponseMeta(r4)?.addresses?.let { result.addAll(it) }
            }
        } catch (_: Exception) {}

        try {
            val q6 = DnsWireCodec.buildQuery(host, DnsWireCodec.TYPE_AAAA, 2)
            val r6 = resolveWire(q6, ipv6Enabled = true)
            if (r6 != null) {
                DnsWireCodec.parseResponseMeta(r6)?.addresses?.let { result.addAll(it) }
            }
        } catch (_: Exception) {}

        if (result.isNotEmpty()) return result

        Log.w(TAG, "All DoH providers failed for $host, falling back to system resolver")
        return resolveSystem(host)
    }

    private fun resolveLocalViaSystem(rawQuery: ByteArray, host: String): ByteArray? {
        val addrs = resolveSystem(host)
        return DnsWireCodec.buildLocalAddressResponse(rawQuery, addrs)
    }

    private fun resolveSystem(host: String): List<InetAddress> =
        try { InetAddress.getAllByName(host).toList() } catch (_: UnknownHostException) { emptyList() }

    private fun isLiteralIp(host: String): Boolean =
        ipLiteralRegex.matches(host) || host.contains(":")

    private fun putCache(key: String, entry: WireCacheEntry) {
        if (wireCache.size >= MAX_CACHE_ENTRIES) {
            val now = System.currentTimeMillis()
            val it = wireCache.entries.iterator()
            var removed = 0
            while (it.hasNext() && removed < 256) {
                val e = it.next()
                if (e.value.expiresAtMs <= now || wireCache.size >= MAX_CACHE_ENTRIES) {
                    it.remove()
                    removed++
                }
            }
        }
        wireCache[key] = entry
    }

    private fun isProviderSkipped(provider: DohProvider): Boolean {
        val until = skipUntilMs[provider.ip] ?: return false
        if (System.currentTimeMillis() >= until) {
            skipUntilMs.remove(provider.ip)
            return false
        }
        return true
    }

    private fun recordProviderSuccess(provider: DohProvider) {
        failureCounts.remove(provider.ip)
        skipUntilMs.remove(provider.ip)
    }

    private fun recordProviderFailure(provider: DohProvider, err: Exception) {
        val count = failureCounts.computeIfAbsent(provider.ip) { AtomicInteger(0) }.incrementAndGet()
        if (count >= FAILURES_TO_SKIP) {
            failureCounts.remove(provider.ip)
            skipUntilMs[provider.ip] = System.currentTimeMillis() + SKIP_PROVIDER_MS
            Log.w(TAG, "DoH provider ${provider.name} (${provider.ip}) failed $count times " +
                    "(${err.message}), circuit-breaker open for ${SKIP_PROVIDER_MS / 1000}s")
        }
    }

    private fun queryProvidersWithCircuitBreaker(
        wireQuery: ByteArray,
        preferEcsOnly: Boolean = false
    ): ByteArray? {
        val ordered = if (preferEcsOnly) {
            PROVIDERS.filter { it.supportsEcs } + PROVIDERS.filter { !it.supportsEcs }
        } else {
            PROVIDERS
        }
        var attemptedAny = false
        for (provider in ordered) {
            if (isProviderSkipped(provider)) continue
            attemptedAny = true
            try {
                val resp = sendWirePost(provider, wireQuery)
                recordProviderSuccess(provider)
                return resp
            } catch (e: Exception) {
                recordProviderFailure(provider, e)
            }
        }
        // If every provider is currently tripped, try the first one anyway to recover immediately.
        if (!attemptedAny && ordered.isNotEmpty()) {
            val first = ordered[0]
            return try {
                val resp = sendWirePost(first, wireQuery)
                recordProviderSuccess(first)
                resp
            } catch (_: Exception) {
                null
            }
        }
        return null
    }

    private fun sendWirePost(provider: DohProvider, wireQuery: ByteArray): ByteArray {
        val pool = pools.computeIfAbsent(provider.ip) { ConcurrentLinkedDeque() }
        val reused = pool.pollFirst()
        val conn = reused ?: openProtectedTls(provider)

        var keepAlive = false
        try {
            val (body, canKeepAlive) = exchangeHttp11(conn, provider, wireQuery)
            keepAlive = canKeepAlive
            return body
        } catch (e: Exception) {
            conn.closeQuietly()
            if (reused == null) throw e
            // Retry once on a fresh TLS connection if the pooled socket went stale.
            val fresh = openProtectedTls(provider)
            try {
                val (body, canKeepAlive) = exchangeHttp11(fresh, provider, wireQuery)
                if (canKeepAlive && pool.size < MAX_IDLE_PER_PROVIDER) {
                    pool.offerFirst(fresh)
                } else {
                    fresh.closeQuietly()
                }
                return body
            } catch (retryErr: Exception) {
                fresh.closeQuietly()
                throw retryErr
            }
        } finally {
            if (keepAlive && pool.size < MAX_IDLE_PER_PROVIDER) {
                pool.offerFirst(conn)
            } else if (keepAlive) {
                conn.closeQuietly()
            }
        }
    }

    private fun openProtectedTls(provider: DohProvider): PooledConn {
        val raw = Socket()
        try {
            val vpn = vpnServiceRef
            if (vpn != null && !vpn.protect(raw)) {
                throw IOException("VpnService.protect() failed for DoH ${provider.ip}")
            }
            raw.tcpNoDelay = true
            raw.connect(InetSocketAddress(provider.ip, HTTPS_PORT), CONNECT_TIMEOUT_MS)
            raw.soTimeout = READ_TIMEOUT_MS

            val sslFactory = SSLSocketFactory.getDefault() as SSLSocketFactory
            val tls = sslFactory.createSocket(raw, provider.ip, HTTPS_PORT, true) as SSLSocket
            tls.soTimeout = READ_TIMEOUT_MS
            tls.startHandshake()
            return PooledConn(
                rawSocket = raw,
                tlsSocket = tls,
                input = BufferedInputStream(tls.inputStream, 8192),
                output = tls.outputStream
            )
        } catch (e: Exception) {
            try { raw.close() } catch (_: Exception) {}
            throw e
        }
    }

    private fun exchangeHttp11(
        conn: PooledConn,
        provider: DohProvider,
        wireQuery: ByteArray
    ): Pair<ByteArray, Boolean> {
        val reqHeader = buildString {
            append("POST ").append(provider.path).append(" HTTP/1.1\r\n")
            append("Host: ").append(provider.ip).append("\r\n")
            append("Content-Type: application/dns-message\r\n")
            append("Accept: application/dns-message\r\n")
            append("Connection: keep-alive\r\n")
            append("Content-Length: ").append(wireQuery.size).append("\r\n\r\n")
        }.toByteArray(Charsets.US_ASCII)

        conn.output.write(reqHeader)
        conn.output.write(wireQuery)
        conn.output.flush()

        val statusLine = readAsciiLine(conn.input)
            ?: throw EOFException("DoH connection closed before status line")
        val parts = statusLine.split(' ', limit = 3)
        if (parts.size < 2 || parts[1] != "200") {
            throw IOException("DoH HTTP status: $statusLine")
        }

        var contentLength = -1
        var chunked = false
        var keepAlive = true
        while (true) {
            val line = readAsciiLine(conn.input) ?: throw EOFException("Truncated DoH headers")
            if (line.isEmpty()) break
            val colon = line.indexOf(':')
            if (colon <= 0) continue
            val k = line.substring(0, colon).trim().lowercase()
            val v = line.substring(colon + 1).trim().lowercase()
            when (k) {
                "content-length" -> contentLength = v.toIntOrNull() ?: -1
                "transfer-encoding" -> if (v.contains("chunked")) chunked = true
                "connection" -> if (v.contains("close")) keepAlive = false
            }
        }

        val body = when {
            chunked -> readChunkedBody(conn.input)
            contentLength >= 0 -> {
                if (contentLength > MAX_RESPONSE_BYTES) throw IOException("DoH response too large")
                readExact(conn.input, contentLength)
            }
            else -> {
                keepAlive = false
                readUntilEof(conn.input)
            }
        }
        return Pair(body, keepAlive)
    }

    private fun readAsciiLine(inp: InputStream): String? {
        val sb = StringBuilder(64)
        var prev = -1
        while (true) {
            val b = inp.read()
            if (b < 0) return if (sb.isEmpty()) null else sb.toString()
            if (b == '\n'.code) {
                if (prev == '\r'.code && sb.isNotEmpty()) {
                    sb.setLength(sb.length - 1)
                }
                return sb.toString()
            }
            sb.append(b.toChar())
            prev = b
            if (sb.length > 4096) throw IOException("HTTP header line too long")
        }
    }

    private fun readExact(inp: InputStream, len: Int): ByteArray {
        val buf = ByteArray(len)
        var off = 0
        while (off < len) {
            val n = inp.read(buf, off, len - off)
            if (n < 0) throw EOFException("Unexpected EOF reading DoH body")
            off += n
        }
        return buf
    }

    private fun readChunkedBody(inp: InputStream): ByteArray {
        val out = ByteArrayOutputStream(512)
        while (true) {
            val sizeLine = readAsciiLine(inp) ?: throw EOFException("EOF in chunk size")
            val hex = sizeLine.substringBefore(';').trim()
            val chunkSize = hex.toIntOrNull(16) ?: throw IOException("Bad chunk size: $sizeLine")
            if (chunkSize == 0) {
                readAsciiLine(inp) // trailing CRLF
                break
            }
            if (out.size() + chunkSize > MAX_RESPONSE_BYTES) throw IOException("Chunked DoH too large")
            out.write(readExact(inp, chunkSize))
            readExact(inp, 2) // CRLF after chunk
        }
        return out.toByteArray()
    }

    private fun readUntilEof(inp: InputStream): ByteArray {
        val out = ByteArrayOutputStream(512)
        val tmp = ByteArray(1024)
        while (true) {
            val n = inp.read(tmp)
            if (n < 0) break
            if (out.size() + n > MAX_RESPONSE_BYTES) throw IOException("DoH response too large")
            out.write(tmp, 0, n)
        }
        return out.toByteArray()
    }

    fun isCisDomain(host: String): Boolean {
        val h = host.lowercase()
        return h.endsWith(".ru") || h.endsWith(".рф") || h.endsWith(".xn--p1ai") ||
                h.endsWith(".su") || h.endsWith(".by") || h.endsWith(".kz") ||
                h.endsWith(".ua") || h.endsWith(".am") || h.endsWith(".az") ||
                h.endsWith(".kg") || h.endsWith(".tj") || h.endsWith(".uz") ||
                h.endsWith(".vk.com") || h.endsWith(".ok.ru") || h.endsWith(".mail.ru")
    }
}
