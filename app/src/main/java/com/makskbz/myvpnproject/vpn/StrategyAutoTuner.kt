package com.makskbz.myvpnproject.vpn

import android.util.Log
import java.io.ByteArrayOutputStream
import java.io.InputStream
import java.net.HttpURLConnection
import java.net.InetSocketAddress
import java.net.Proxy
import java.net.Socket
import java.net.URL
import java.security.SecureRandom
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.Semaphore

/**
 * StrategyAutoTuner — VPN_KBZMAX v4.5 CIS-MAX
 *
 * Implements late-2026 anti-DPI probing best practices (Kometfy, NetFix Mobile,
 * LinFix, Autumn 2026 Guide):
 *   1. Anti-burst TLS handshake limiter: at most 3 concurrent handshakes per SNI
 *      so TSPU never triggers a 2-10 minute behavioral node freeze.
 *   2. Post-Quantum Chrome ClientHello generator (`X25519MLKEM768`, ~1.8 KB) with
 *      SNI placed AFTER the 1216-byte ML-KEM key_share — catches strategies that
 *      only pass short 400 B handshakes but fail in real Chromium browsers.
 *   3. Real payload transfer check (>= 24 KiB download + full Content-Length
 *      verification) routed explicitly through our local SOCKS5 `ciadpi` proxy,
 *      detecting 16-24 KB behavioral freezes that `generate_204` misses.
 */
object StrategyAutoTuner {

    private const val TAG = "StrategyAutoTuner"
    const val MIN_FREEZE_THRESHOLD_BYTES = 24 * 1024 // > 16-24 KB TSPU freeze threshold
    private const val MAX_CONCURRENT_PER_SNI = 3
    private val random = SecureRandom()

    // Per-SNI semaphore preventing >3 parallel TLS handshakes to the same host.
    private val sniGuards = ConcurrentHashMap<String, Semaphore>()

    fun <T> withSniBurstGuard(sni: String, block: () -> T): T {
        val key = sni.lowercase()
        val sem = sniGuards.computeIfAbsent(key) { Semaphore(MAX_CONCURRENT_PER_SNI, true) }
        sem.acquire()
        return try {
            block()
        } finally {
            sem.release()
        }
    }

    /**
     * Builds a realistic ~1.8 KB TLS 1.3 ClientHello mimicking modern Chrome with
     * hybrid post-quantum key exchange `X25519MLKEM768` (group `0x11EC`, 1216-byte
     * key share) placed BEFORE the SNI extension so the SNI sits past byte 1360
     * (second TCP segment on MTU=1400 TUN).
     */
    fun buildPostQuantumClientHello(sniHost: String): ByteArray {
        val sniBytes = sniHost.trim().lowercase().toByteArray(Charsets.US_ASCII)

        // Build extensions block
        val ext = ByteArrayOutputStream(1600)

        // 1. supported_versions (0x002b): TLS 1.3 (0x0304), TLS 1.2 (0x0303)
        writeU16(ext, 0x002B)
        writeU16(ext, 5)
        ext.write(4)
        writeU16(ext, 0x0304)
        writeU16(ext, 0x0303)

        // 2. supported_groups (0x000a): X25519MLKEM768 (0x11ec), x25519 (0x001d), secp256r1 (0x0017)
        writeU16(ext, 0x000A)
        writeU16(ext, 8)
        writeU16(ext, 6)
        writeU16(ext, 0x11EC)
        writeU16(ext, 0x001D)
        writeU16(ext, 0x0017)

        // 3. key_share (0x0033): X25519MLKEM768 (1216 bytes) + X25519 (32 bytes)
        val mlkemKey = ByteArray(1216).also { random.nextBytes(it) }
        val x25519Key = ByteArray(32).also { random.nextBytes(it) }
        val ksListLen = (4 + mlkemKey.size) + (4 + x25519Key.size)
        writeU16(ext, 0x0033)
        writeU16(ext, 2 + ksListLen)
        writeU16(ext, ksListLen)
        writeU16(ext, 0x11EC)
        writeU16(ext, mlkemKey.size)
        ext.write(mlkemKey)
        writeU16(ext, 0x001D)
        writeU16(ext, x25519Key.size)
        ext.write(x25519Key)

        // 4. signature_algorithms (0x000d)
        writeU16(ext, 0x000D)
        writeU16(ext, 10)
        writeU16(ext, 8)
        writeU16(ext, 0x0403)
        writeU16(ext, 0x0804)
        writeU16(ext, 0x0401)
        writeU16(ext, 0x0503)

        // 5. ALPN (0x0010): h2, http/1.1
        val alpn = byteArrayOf(2, 'h'.code.toByte(), '2'.code.toByte(), 8,
            'h'.code.toByte(), 't'.code.toByte(), 't'.code.toByte(), 'p'.code.toByte(),
            '/'.code.toByte(), '1'.code.toByte(), '.'.code.toByte(), '1'.code.toByte())
        writeU16(ext, 0x0010)
        writeU16(ext, 2 + alpn.size)
        writeU16(ext, alpn.size)
        ext.write(alpn)

        // 6. Padding extension (0x0015) so SNI is guaranteed past byte 1400 (2nd TCP segment)
        val padLen = 200
        writeU16(ext, 0x0015)
        writeU16(ext, padLen)
        ext.write(ByteArray(padLen))

        // 7. server_name (0x0000) placed AFTER ML-KEM key_share + padding
        writeU16(ext, 0x0000)
        writeU16(ext, 5 + sniBytes.size)
        writeU16(ext, 3 + sniBytes.size)
        ext.write(0x00) // host_name
        writeU16(ext, sniBytes.size)
        ext.write(sniBytes)

        val extBytes = ext.toByteArray()

        // ClientHello body
        val body = ByteArrayOutputStream(1800)
        writeU16(body, 0x0303) // legacy_version = TLS 1.2
        val clientRandom = ByteArray(32).also { random.nextBytes(it) }
        body.write(clientRandom)
        val sessionId = ByteArray(32).also { random.nextBytes(it) }
        body.write(32)
        body.write(sessionId)
        // Cipher suites
        val ciphers = intArrayOf(0x1301, 0x1302, 0x1303, 0xC02B, 0xC02F, 0xCCA9, 0xCCA8)
        writeU16(body, ciphers.size * 2)
        for (cs in ciphers) writeU16(body, cs)
        // Compression methods: null
        body.write(1)
        body.write(0)
        // Extensions
        writeU16(body, extBytes.size)
        body.write(extBytes)

        val bodyBytes = body.toByteArray()
        val hsLen = bodyBytes.size
        val recLen = 4 + hsLen

        val out = ByteArrayOutputStream(5 + recLen)
        // TLS Record header: Handshake (0x16), legacy TLS 1.0 (0x03 0x01), length
        out.write(0x16)
        out.write(0x03)
        out.write(0x01)
        writeU16(out, recLen)
        // Handshake header: ClientHello (0x01), 24-bit length
        out.write(0x01)
        out.write((hsLen ushr 16) and 0xFF)
        out.write((hsLen ushr 8) and 0xFF)
        out.write(hsLen and 0xFF)
        out.write(bodyBytes)
        return out.toByteArray()
    }

    /**
     * Sends a ~1.8 KB Post-Quantum ClientHello through the local SOCKS5 proxy
     * in two explicit TCP writes (1360 B + remainder, reproducing MTU=1400 TUN
     * segmentation) and checks for a valid TLS ServerHello (`16 03 .. 02`).
     */
    fun probePostQuantumHandshakeViaSocks(
        socksPort: Int,
        host: String,
        port: Int = 443,
        timeoutMs: Int = 3500
    ): Pair<Boolean, Long> = withSniBurstGuard(host) {
        val start = System.currentTimeMillis()
        var sock: Socket? = null
        try {
            val ip = DohResolver.resolve(host).firstOrNull()?.hostAddress ?: return@withSniBurstGuard Pair(false, -1L)
            sock = Socket()
            sock.tcpNoDelay = true
            sock.connect(InetSocketAddress("127.0.0.1", socksPort), timeoutMs)
            sock.soTimeout = timeoutMs

            val out = sock.getOutputStream()
            val inp = sock.getInputStream()

            // Minimal SOCKS5 CONNECT (no auth)
            out.write(byteArrayOf(0x05, 0x01, 0x00))
            out.flush()
            val authRep = ByteArray(2)
            readExact(inp, authRep)
            if (authRep[0].toInt() != 5 || authRep[1].toInt() != 0) return@withSniBurstGuard Pair(false, -1L)

            val ipBytes = java.net.InetAddress.getByName(ip).address
            val atype = if (ipBytes.size == 4) 0x01 else 0x04
            val req = ByteArray(4 + ipBytes.size + 2)
            req[0] = 0x05; req[1] = 0x01; req[2] = 0x00; req[3] = atype.toByte()
            System.arraycopy(ipBytes, 0, req, 4, ipBytes.size)
            req[4 + ipBytes.size] = ((port ushr 8) and 0xFF).toByte()
            req[5 + ipBytes.size] = (port and 0xFF).toByte()
            out.write(req)
            out.flush()

            val repHdr = ByteArray(4)
            readExact(inp, repHdr)
            if (repHdr[1].toInt() != 0) return@withSniBurstGuard Pair(false, -1L)
            val skipLen = when (repHdr[3].toInt() and 0xFF) {
                0x01 -> 6
                0x04 -> 18
                0x03 -> (inp.read().coerceAtLeast(0)) + 2
                else -> 6
            }
            readExact(inp, ByteArray(skipLen))

            // Send ~1.8 KB PQ ClientHello split at 1360 bytes (simulating TUN MTU=1400)
            val ch = buildPostQuantumClientHello(host)
            val splitAt = minOf(1360, ch.size)
            out.write(ch, 0, splitAt)
            out.flush()
            if (splitAt < ch.size) {
                Thread.sleep(2)
                out.write(ch, splitAt, ch.size - splitAt)
                out.flush()
            }

            // Read TLS ServerHello header (`16 03 xx len_hi len_lo 02`)
            val sh = ByteArray(6)
            readExact(inp, sh)
            val ok = sh[0] == 0x16.toByte() && sh[1] == 0x03.toByte() && sh[5] == 0x02.toByte()
            Pair(ok, System.currentTimeMillis() - start)
        } catch (_: Exception) {
            Pair(false, System.currentTimeMillis() - start)
        } finally {
            try { sock?.close() } catch (_: Exception) {}
        }
    }

    data class PayloadProbeResult(
        val ok: Boolean,
        val bytesReceived: Long,
        val declaredLength: Long,
        val httpCode: Int,
        val elapsedMs: Long,
        val suspected16KbFreeze: Boolean
    )

    /**
     * Real payload connectivity probe routed explicitly through `127.0.0.1:<socksPort>`.
     * Reads the full response body (and verifies `bytesReceived >= declaredLength` or
     * `>= minBytes`) so a 16-24 KB behavioral freeze is reliably detected.
     */
    fun probePayloadViaSocks(
        urlStr: String,
        socksPort: Int?,
        minExpectedBytes: Int = MIN_FREEZE_THRESHOLD_BYTES,
        connectTimeoutMs: Int = 3500,
        readTimeoutMs: Int = 5500
    ): PayloadProbeResult {
        val url = URL(urlStr)
        val host = url.host
        return withSniBurstGuard(host) {
            val start = System.currentTimeMillis()
            var conn: HttpURLConnection? = null
            var bytesRead = 0L
            var declared = -1L
            var code = -1
            try {
                // Warm DoH cache before opening connection
                try { DohResolver.resolve(host) } catch (_: Exception) {}

                val proxy = if (socksPort != null && socksPort > 0) {
                    Proxy(Proxy.Type.SOCKS, InetSocketAddress("127.0.0.1", socksPort))
                } else {
                    Proxy.NO_PROXY
                }
                conn = (url.openConnection(proxy) as HttpURLConnection).apply {
                    connectTimeout = connectTimeoutMs
                    readTimeout = readTimeoutMs
                    instanceFollowRedirects = true
                    useCaches = false
                    setRequestProperty("Cache-Control", "no-cache, no-store")
                    setRequestProperty("Accept-Encoding", "identity")
                    setRequestProperty("User-Agent", "Mozilla/5.0 (Linux; Android 14) Chrome/131.0.0.0 Mobile Safari/537.36")
                }
                code = conn.responseCode
                declared = conn.contentLengthLong
                val stream = try { conn.inputStream } catch (_: Exception) { conn.errorStream }
                if (stream != null) {
                    val buf = ByteArray(8192)
                    while (true) {
                        val n = stream.read(buf)
                        if (n == -1) break
                        bytesRead += n
                        if (bytesRead >= 256 * 1024L) break // cap at 256 KiB
                    }
                    try { stream.close() } catch (_: Exception) {}
                }
                val elapsed = System.currentTimeMillis() - start
                val complete = (declared <= 0L || bytesRead >= declared)
                val passedSize = bytesRead >= minExpectedBytes || (declared in 1 until minExpectedBytes && bytesRead >= declared)
                val ok = code in 200..399 && complete && passedSize
                val freeze = !ok && code in 200..399 && bytesRead in 1..28_000L
                PayloadProbeResult(ok, bytesRead, declared, code, elapsed, freeze)
            } catch (e: Exception) {
                val elapsed = System.currentTimeMillis() - start
                val freeze = code in 200..399 && bytesRead in 1..28_000L
                Log.d(TAG, "probePayloadViaSocks($urlStr) failed: ${e.message} read=$bytesRead")
                PayloadProbeResult(false, bytesRead, declared, code, elapsed, freeze)
            } finally {
                try { conn?.disconnect() } catch (_: Exception) {}
            }
        }
    }

    /**
     * Tests real connectivity through the active local `ciadpi` SOCKS5 proxy
     * using >24 KB payload targets (catches 16 KB freezes that `generate_204` misses).
     */
    fun verifyActiveProxyHealth(socksPort: Int): Boolean {
        // Primary: YouTube thumbnail (~25-30 KB, real YouTube CDN)
        // Secondary: Cloudflare 32 KB random uncompressible download
        val targets = listOf(
            Pair("https://i.ytimg.com/vi/jNQXAC9IVRw/hqdefault.jpg", 18 * 1024),
            Pair("https://speed.cloudflare.com/__down?bytes=32768", 24 * 1024)
        )
        for ((url, minBytes) in targets) {
            val res = probePayloadViaSocks(url, socksPort, minExpectedBytes = minBytes)
            if (res.ok) return true
        }
        return false
    }

    private fun readExact(inp: InputStream, dst: ByteArray) {
        var off = 0
        while (off < dst.size) {
            val n = inp.read(dst, off, dst.size - off)
            if (n <= 0) throw java.io.EOFException("EOF")
            off += n
        }
    }

    private fun writeU16(out: ByteArrayOutputStream, v: Int) {
        out.write((v ushr 8) and 0xFF)
        out.write(v and 0xFF)
    }
}
