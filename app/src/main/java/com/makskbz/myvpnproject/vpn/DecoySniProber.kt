package com.makskbz.myvpnproject.vpn

import android.net.VpnService
import android.util.Log
import java.io.ByteArrayOutputStream
import java.net.Inet4Address
import java.net.InetSocketAddress
import java.net.Socket
import java.security.SecureRandom
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory

/**
 * DecoySniProber — VPN_KBZMAX v4.0 CIS-MAX
 *
 * Background probe that verifies which neutral/whitelisted SNI currently
 * passes TSPU's ~16 KB (~20 packet) stateful limit when used as a
 * same-source-port decoy handshake (see native byedpi/decoy_conn.c).
 *
 * Periodically tests candidate SNIs against a remote HTTPS endpoint by:
 *   1. Opening a protected TCP socket, sending a randomized TLS ClientHello
 *      carrying the candidate SNI, reading 1 byte, and closing with RST
 *      (SO_LINGER=0) to avoid TIME_WAIT.
 *   2. Reopening from the exact same ephemeral local port after 50ms.
 *   3. Sending >25 small TCP segments over TLS and confirming the server
 *      still responds (proving the 4-tuple was not frozen at ~20 packets).
 *
 * Pushes the verified SNI to native ciadpi via ProxyEngine.setActiveDecoySni().
 */
object DecoySniProber {

    private const val TAG = "DecoySniProber"
    private const val PROBE_HOST = "example.com"
    private const val HTTPS_PORT = 443
    private const val CONNECT_TIMEOUT_MS = 2500
    private const val READ_TIMEOUT_MS = 3500
    private const val REOPEN_DELAY_MS = 50L
    private const val CHECK_PACKETS = 25
    private const val CHECK_INTERVAL_MS = 30 * 60 * 1000L // 30 minutes
    private const val RETRY_INTERVAL_MS = 60 * 1000L      // 1 minute

    private val CANDIDATE_SNIS = listOf(
        "www.wikipedia.org",
        "habr.com",
        "nodejs.org",
        "gitlab.com",
        "pypi.org",
        "www.python.org",
        "www.debian.org",
        "kernel.org",
        "www.nvidia.com",
        "www.microsoft.com"
    )

    @Volatile private var running = false
    @Volatile private var thread: Thread? = null
    @Volatile var currentSni: String = CANDIDATE_SNIS[0]
        private set

    private val rng = SecureRandom()

    fun start(vpnService: VpnService) {
        if (running) return
        running = true
        thread = Thread({
            try {
                // Brief startup delay so TUN and DoH settle first.
                Thread.sleep(2000)
                while (running) {
                    val found = selectWorkingSni(vpnService)
                    val waitMs = if (found) CHECK_INTERVAL_MS else RETRY_INTERVAL_MS
                    Thread.sleep(waitMs)
                }
            } catch (_: InterruptedException) {
                // Stopped normally
            } catch (e: Throwable) {
                Log.w(TAG, "Prober stopped: ${e.message}")
            }
        }, "DecoySniProber").apply { isDaemon = true; start() }
    }

    fun stop() {
        running = false
        thread?.interrupt()
        thread = null
    }

    private fun selectWorkingSni(vpnService: VpnService): Boolean {
        val addrs = try {
            DohResolver.resolve(PROBE_HOST).filterIsInstance<Inet4Address>()
        } catch (_: Exception) {
            emptyList()
        }
        val targetIp = addrs.firstOrNull()?.hostAddress ?: return false

        val startIdx = CANDIDATE_SNIS.indexOf(currentSni).coerceAtLeast(0)
        val ordered = CANDIDATE_SNIS.subList(startIdx, CANDIDATE_SNIS.size) +
            CANDIDATE_SNIS.subList(0, startIdx)

        for (candidate in ordered) {
            if (!running) return false
            for (attempt in 0 until 2) {
                if (!running) return false
                if (probeCandidate(vpnService, targetIp, candidate)) {
                    currentSni = candidate
                    ProxyEngine.setActiveDecoySni(candidate)
                    Log.i(TAG, "Verified working decoy SNI: $candidate")
                    return true
                }
            }
        }
        Log.w(TAG, "No decoy SNI verified on this cycle — keeping $currentSni")
        return false
    }

    private fun probeCandidate(vpnService: VpnService, targetIp: String, sni: String): Boolean {
        val peer = InetSocketAddress(targetIp, HTTPS_PORT)
        var localBind: InetSocketAddress? = null

        // Phase 1: Decoy TLS ClientHello with candidate SNI, read 1 byte, close with RST.
        val decoySock = Socket()
        try {
            if (!vpnService.protect(decoySock)) return false
            decoySock.tcpNoDelay = true
            decoySock.connect(peer, CONNECT_TIMEOUT_MS)
            decoySock.soTimeout = READ_TIMEOUT_MS
            localBind = decoySock.localSocketAddress as? InetSocketAddress ?: return false

            val hello = buildClientHello(sni)
            decoySock.getOutputStream().write(hello)
            decoySock.getOutputStream().flush()

            val firstByte = decoySock.getInputStream().read()
            if (firstByte < 0) return false

            // Immediate RST so kernel releases local port without TIME_WAIT.
            decoySock.setSoLinger(true, 0)
        } catch (_: Exception) {
            return false
        } finally {
            try { decoySock.close() } catch (_: Exception) {}
        }

        try {
            Thread.sleep(REOPEN_DELAY_MS)
        } catch (_: InterruptedException) {
            return false
        }

        // Phase 2: Reopen from exact same local port and verify >25 packets survive.
        val raw = Socket()
        var tls: SSLSocket? = null
        return try {
            if (!vpnService.protect(raw)) return false
            raw.reuseAddress = true
            raw.tcpNoDelay = true
            raw.bind(localBind)
            raw.connect(peer, CONNECT_TIMEOUT_MS)
            raw.soTimeout = READ_TIMEOUT_MS

            val factory = SSLSocketFactory.getDefault() as SSLSocketFactory
            tls = factory.createSocket(raw, PROBE_HOST, HTTPS_PORT, true) as SSLSocket
            tls.soTimeout = READ_TIMEOUT_MS
            tls.startHandshake()

            val out = tls.outputStream
            out.write("HEAD / HTTP/1.1\r\nHost: $PROBE_HOST\r\nX-Probe: ".toByteArray(Charsets.US_ASCII))
            out.flush()
            val oneByte = byteArrayOf('a'.code.toByte())
            for (i in 0 until CHECK_PACKETS) {
                out.write(oneByte)
                out.flush()
                Thread.sleep(5)
            }
            out.write("\r\nConnection: close\r\n\r\n".toByteArray(Charsets.US_ASCII))
            out.flush()

            tls.inputStream.read() >= 0
        } catch (_: Exception) {
            false
        } finally {
            try { tls?.close() } catch (_: Exception) {}
            try { raw.close() } catch (_: Exception) {}
        }
    }

    /**
     * Constructs a clean RFC 5246/8446 TLS ClientHello packet with a fresh
     * 32-byte random and the requested SNI extension (type 0x0000).
     */
    internal fun buildClientHello(sni: String): ByteArray {
        val hostBytes = sni.toByteArray(Charsets.US_ASCII)
        val sniEntryLen = 3 + hostBytes.size       // type(1) + len(2) + host
        val sniExtDataLen = 2 + sniEntryLen        // list_len(2) + entry

        val exts = ByteArrayOutputStream(64)
        // Extension 0x0000: server_name
        writeU16(exts, 0x0000)
        writeU16(exts, sniExtDataLen)
        writeU16(exts, sniEntryLen)
        exts.write(0x00) // host_name
        writeU16(exts, hostBytes.size)
        exts.write(hostBytes)

        // Extension 0x002b: supported_versions (TLS 1.3, TLS 1.2)
        writeU16(exts, 0x002b)
        writeU16(exts, 5)
        exts.write(4)
        writeU16(exts, 0x0304)
        writeU16(exts, 0x0303)

        // Extension 0x000a: supported_groups (x25519, secp256r1)
        writeU16(exts, 0x000a)
        writeU16(exts, 6)
        writeU16(exts, 4)
        writeU16(exts, 0x001d)
        writeU16(exts, 0x0017)

        val extBytes = exts.toByteArray()

        val body = ByteArrayOutputStream(256)
        writeU16(body, 0x0303) // legacy_version TLS 1.2
        val random = ByteArray(32).also { rng.nextBytes(it) }
        body.write(random)
        body.write(0) // legacy_session_id length = 0
        // Cipher suites (4 common modern suites)
        writeU16(body, 8)
        writeU16(body, 0x1301) // TLS_AES_128_GCM_SHA256
        writeU16(body, 0x1302) // TLS_AES_256_GCM_SHA384
        writeU16(body, 0xc02f) // TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256
        writeU16(body, 0xc02b) // TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256
        body.write(1) // compression methods len
        body.write(0) // null compression
        writeU16(body, extBytes.size)
        body.write(extBytes)

        val bodyBytes = body.toByteArray()
        val hsLen = bodyBytes.size
        val recLen = 4 + hsLen

        val out = ByteArrayOutputStream(5 + recLen)
        out.write(0x16) // Handshake
        writeU16(out, 0x0301) // record version TLS 1.0
        writeU16(out, recLen)
        out.write(0x01) // ClientHello
        out.write((hsLen ushr 16) and 0xFF)
        out.write((hsLen ushr 8) and 0xFF)
        out.write(hsLen and 0xFF)
        out.write(bodyBytes)
        return out.toByteArray()
    }

    private fun writeU16(out: ByteArrayOutputStream, v: Int) {
        out.write((v ushr 8) and 0xFF)
        out.write(v and 0xFF)
    }
}
