package com.makskbz.myvpnproject.vpn

import android.content.Context
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.net.VpnService
import android.os.Build
import android.util.Base64
import android.util.Log
import java.io.BufferedInputStream
import java.io.ByteArrayOutputStream
import java.io.EOFException
import java.io.IOException
import java.io.InputStream
import java.io.OutputStream
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket
import java.security.MessageDigest
import java.security.SecureRandom
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import javax.crypto.Cipher
import javax.crypto.spec.IvParameterSpec
import javax.crypto.spec.SecretKeySpec
import javax.net.ssl.SNIHostName
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory
import kotlin.math.abs

/**
 * TelegramWsBridge — VPN_KBZMAX v4.5 CIS-MAX
 *
 * Pure-Kotlin local MTProto (`obfuscated2`) -> WebSocket bridge on `127.0.0.1`
 * (zero external native/Rust binary bloat).
 *
 * Architecture inspired by tg-ws-proxy / Kometfy / NetFix Mobile:
 *   1. Accepts Telegram app connections on `127.0.0.1:<port>` using standard
 *      `tg://proxy?server=127.0.0.1&port=<port>&secret=dd<32hex>` link.
 *   2. Decrypts client `obfuscated2` 64-byte init header (SHA-256 + AES-256-CTR),
 *      validates transport tag (`0xef`/`0xee`/`0xdd`), and extracts target DC ID.
 *   3. Routes via 3-tier gateway:
 *        Tier 1: Official Telegram WebSocket (`wss://kwsN.web.telegram.org/apiws`,
 *                direct IP `149.154.167.220:443` with proper SNI for DC2/DC4;
 *                600 s cooldown on blocked DC).
 *        Tier 2: Optional user Cloudflare Flexible SSL domain (`wss://kwsN.<domain>/apiws`;
 *                45 s cooldown on failure).
 *        Tier 3: Direct TCP fallback (`DC_IPS[dc]:443`), also used automatically
 *                when a foreign third-party VPN (`TRANSPORT_VPN`) is detected.
 *   4. Splits MTProto packets cleanly into individual RFC 6455 binary WebSocket frames.
 *   5. Includes built-in `selfTest()` sending `req_pq_multi` (0xbe7e8ef1) to DC2
 *      and validating `resPQ` (0x05162463) latency.
 */
object TelegramWsBridge {

    private const val TAG = "TelegramWsBridge"
    private const val PREFS_NAME = "myvpn_tg_bridge"
    private const val KEY_SECRET_HEX = "mtproto_secret_hex"
    private const val DEFAULT_PORT = 1443
    private const val CONNECT_TIMEOUT_MS = 8000
    private const val READ_TIMEOUT_MS = 30000
    private const val DC_BLOCK_COOLDOWN_MS = 600_000L
    private const val CF_DOMAIN_COOLDOWN_MS = 45_000L

    private const val TAG_ABRIDGED = 0xefefefef.toInt()
    private const val TAG_INTERMEDIATE = 0xeeeeeeee.toInt()
    private const val TAG_PADDED = 0xdddddddd.toInt()

    val DC_IPS: Map<Int, String> = mapOf(
        1 to "149.154.175.50",
        2 to "149.154.167.51",
        3 to "149.154.175.100",
        4 to "149.154.167.91",
        5 to "91.108.56.130",
        203 to "91.105.192.100"
    )

    private const val KWS_DIRECT_DC24_IP = "149.154.167.220"

    private val random = SecureRandom()
    private val running = AtomicBoolean(false)
    private val activeClients = AtomicInteger(0)
    private val blockedDcUntil = ConcurrentHashMap<Int, Long>()
    private val failedCfUntil = ConcurrentHashMap<String, Long>()

    @Volatile private var serverSocket: ServerSocket? = null
    @Volatile private var acceptThread: Thread? = null
    @Volatile private var workerPool: ExecutorService? = null
    @Volatile private var vpnServiceRef: VpnService? = null
    @Volatile private var appContextRef: Context? = null
    @Volatile private var secretBytes: ByteArray = ByteArray(16)
    @Volatile private var secretHex: String = ""
    @Volatile private var cfDomain: String = ""

    @Volatile
    var listeningPort: Int = 0
        private set

    fun isRunning(): Boolean = running.get()
    fun activeConnections(): Int = activeClients.get()

    fun attachVpnService(service: VpnService?) {
        vpnServiceRef = service
    }

    fun setCloudflareDomain(domain: String) {
        cfDomain = DomainNormalizer.normalize(domain) ?: ""
    }

    fun flushStateOnNetworkChange() {
        blockedDcUntil.clear()
        failedCfUntil.clear()
        Log.i(TAG, "TelegramWsBridge state flushed after network change")
    }

    /**
     * Loads or generates the persistent 16-byte MTProto secret so `tg://proxy`
     * remains valid across restarts.
     */
    fun getOrCreateSecretHex(context: Context): String {
        if (secretHex.length == 32) return secretHex
        val prefs = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
        val saved = prefs.getString(KEY_SECRET_HEX, null)
        if (saved != null && saved.length == 32 && saved.all { it in '0'..'9' || it in 'a'..'f' }) {
            secretHex = saved
            secretBytes = hexToBytes(saved)
            return saved
        }
        val raw = ByteArray(16)
        random.nextBytes(raw)
        val hex = bytesToHex(raw)
        prefs.edit().putString(KEY_SECRET_HEX, hex).apply()
        secretBytes = raw
        secretHex = hex
        return hex
    }

    /**
     * Returns the official 1-tap Telegram proxy configuration deep link.
     */
    fun buildProxyUri(context: Context): String {
        val sec = getOrCreateSecretHex(context)
        val port = if (listeningPort > 0) listeningPort else DEFAULT_PORT
        return "tg://proxy?server=127.0.0.1&port=$port&secret=dd$sec"
    }

    @Synchronized
    fun start(
        context: Context,
        vpnService: VpnService? = null,
        cloudflareDomain: String = "",
        preferredPort: Int = DEFAULT_PORT
    ): Int {
        appContextRef = context.applicationContext
        if (vpnService != null) vpnServiceRef = vpnService
        setCloudflareDomain(cloudflareDomain)
        getOrCreateSecretHex(context)

        if (running.get() && listeningPort > 0) {
            return listeningPort
        }

        val ss = try {
            ServerSocket().apply {
                reuseAddress = true
                bind(InetSocketAddress("127.0.0.1", preferredPort))
            }
        } catch (_: Exception) {
            ServerSocket().apply {
                reuseAddress = true
                bind(InetSocketAddress("127.0.0.1", 0))
            }
        }

        serverSocket = ss
        listeningPort = ss.localPort
        running.set(true)
        workerPool = Executors.newCachedThreadPool { r ->
            Thread(r, "TgWsWorker").apply { isDaemon = true }
        }
        acceptThread = Thread({ acceptLoop(ss) }, "TgWsAccept").apply {
            isDaemon = true
            start()
        }
        Log.i(TAG, "TelegramWsBridge started on 127.0.0.1:$listeningPort")
        return listeningPort
    }

    @Synchronized
    fun stop() {
        running.set(false)
        try { serverSocket?.close() } catch (_: Exception) {}
        serverSocket = null
        listeningPort = 0
        acceptThread?.interrupt()
        acceptThread = null
        workerPool?.shutdownNow()
        workerPool = null
        Log.i(TAG, "TelegramWsBridge stopped")
    }

    private fun acceptLoop(ss: ServerSocket) {
        while (running.get()) {
            try {
                val client = ss.accept()
                client.tcpNoDelay = true
                client.soTimeout = READ_TIMEOUT_MS
                workerPool?.submit {
                    activeClients.incrementAndGet()
                    try {
                        handleClient(client)
                    } catch (e: Exception) {
                        Log.d(TAG, "Client session ended: ${e.message}")
                    } finally {
                        activeClients.decrementAndGet()
                        try { client.close() } catch (_: Exception) {}
                    }
                }
            } catch (_: IOException) {
                if (!running.get()) break
            }
        }
    }

    // ── MTProto obfuscated2 handshake & cipher math ──────────────────────

    enum class MtprotoTransport(val tag: Int) {
        ABRIDGED(TAG_ABRIDGED),
        INTERMEDIATE(TAG_INTERMEDIATE),
        PADDED_INTERMEDIATE(TAG_PADDED)
    }

    data class ClientHandshake(
        val transport: MtprotoTransport,
        val dcId: Int,
        val isMedia: Boolean,
        val isTest: Boolean,
        val decCipher: Cipher,
        val encCipher: Cipher
    )

    data class RelayHandshake(
        val initPacket: ByteArray,
        val encCipher: Cipher,
        val decCipher: Cipher
    )

    /**
     * Parses and validates the 64-byte MTProto `obfuscated2` client header.
     * Returns null if secret mismatch / unrecognized transport tag.
     */
    fun parseClientInit(init: ByteArray, secret: ByteArray): ClientHandshake? {
        if (init.size != 64 || secret.size != 16) return null

        val decKey = sha256(init.copyOfRange(8, 40) + secret)
        val decIv = init.copyOfRange(40, 56)

        val reversed = init.copyOfRange(8, 56).reversedArray()
        val encKey = sha256(reversed.copyOfRange(0, 32) + secret)
        val encIv = reversed.copyOfRange(32, 48)

        val decCipher = newAesCtrCipher(decKey, decIv)
        val encCipher = newAesCtrCipher(encKey, encIv)

        val decrypted = decCipher.update(init) ?: return null
        val tag = readInt32BE(decrypted, 56)
        val transport = when (tag) {
            TAG_ABRIDGED -> MtprotoTransport.ABRIDGED
            TAG_INTERMEDIATE -> MtprotoTransport.INTERMEDIATE
            TAG_PADDED -> MtprotoTransport.PADDED_INTERMEDIATE
            else -> return null
        }

        val rawDc = ((decrypted[60].toInt() and 0xFF) or ((decrypted[61].toInt() and 0xFF) shl 8)).toShort().toInt()
        val isMedia = rawDc < 0
        var absDc = abs(rawDc)
        var isTest = false
        if (absDc >= 10000) {
            isTest = true
            absDc -= 10000
        }
        if (absDc == 0) absDc = 2

        return ClientHandshake(transport, absDc, isMedia, isTest, decCipher, encCipher)
    }

    /**
     * Generates a fresh 64-byte outbound `obfuscated2` header (without user secret)
     * with forbidden plaintext signature prefixes filtered out.
     */
    fun buildRelayInit(transport: MtprotoTransport, rawDcSigned: Int): RelayHandshake {
        val init = ByteArray(64)
        while (true) {
            random.nextBytes(init)
            if (isValidObfuscatedPrefix(init)) break
        }
        // Place transport tag at bytes 56..59 and DC id LE at 60..61
        writeInt32BE(init, 56, transport.tag)
        init[60] = (rawDcSigned and 0xFF).toByte()
        init[61] = ((rawDcSigned ushr 8) and 0xFF).toByte()

        val encKey = init.copyOfRange(8, 40)
        val encIv = init.copyOfRange(40, 56)
        val reversed = init.copyOfRange(8, 56).reversedArray()
        val decKey = reversed.copyOfRange(0, 32)
        val decIv = reversed.copyOfRange(32, 48)

        val encCipher = newAesCtrCipher(encKey, encIv)
        val decCipher = newAesCtrCipher(decKey, decIv)

        val encrypted = encCipher.update(init)!!
        // Bytes 0..55 stay plaintext; bytes 56..63 carry encrypted tail
        System.arraycopy(encrypted, 56, init, 56, 8)
        return RelayHandshake(init, encCipher, decCipher)
    }

    fun isValidObfuscatedPrefix(buf: ByteArray): Boolean {
        if (buf.size < 8) return false
        if ((buf[0].toInt() and 0xFF) == 0xEF) return false
        val first4 = readInt32BE(buf, 0)
        val second4 = readInt32BE(buf, 4)
        if (second4 == 0) return false
        return when (first4) {
            0x48454144, // "HEAD"
            0x504F5354, // "POST"
            0x47455420, // "GET "
            0x4F505449, // "OPTI"
            0x16030102, // TLS ClientHello prefix
            TAG_INTERMEDIATE,
            TAG_PADDED -> false
            else -> true
        }
    }

    // ── Session handling & 3-tier gateway ────────────────────────────────

    private fun handleClient(client: Socket) {
        val cin = BufferedInputStream(client.getInputStream())
        val cout = client.getOutputStream()

        val initBuf = ByteArray(64)
        readFully(cin, initBuf)

        val hs = parseClientInit(initBuf, secretBytes) ?: return
        val rawDcSigned = (if (hs.isTest) hs.dcId + 10000 else hs.dcId) * (if (hs.isMedia) -1 else 1)
        val relay = buildRelayInit(hs.transport, rawDcSigned)

        val foreignVpn = isForeignVpnActive()
        val ws = if (!foreignVpn && !hs.isTest) {
            connectWebSocketGateway(hs.dcId, hs.isMedia)
        } else null

        if (ws != null) {
            try {
                relayOverWebSocket(client, cin, cout, hs, relay, ws)
            } finally {
                ws.closeQuietly()
            }
            return
        }

        // Tier 3: Direct TCP fallback to Telegram DC
        val dcIp = DC_IPS[hs.dcId] ?: DC_IPS[2]!!
        val upstream = openProtectedTcp(dcIp, 443)
        try {
            val uin = BufferedInputStream(upstream.getInputStream())
            val uout = upstream.getOutputStream()
            uout.write(relay.initPacket)
            uout.flush()
            relayOverRawTcp(cin, cout, uin, uout, hs, relay)
        } finally {
            try { upstream.close() } catch (_: Exception) {}
        }
    }

    private fun connectWebSocketGateway(dcId: Int, isMedia: Boolean): SimpleWsClient? {
        val now = System.currentTimeMillis()
        // Tier 1: Official Telegram WebSocket (`wss://kwsN.web.telegram.org/apiws`)
        val blockedUntil = blockedDcUntil[dcId] ?: 0L
        if (now >= blockedUntil) {
            val hosts = if (isMedia) {
                listOf("kws$dcId-1.web.telegram.org", "kws$dcId.web.telegram.org")
            } else {
                listOf("kws$dcId.web.telegram.org")
            }
            for (sni in hosts) {
                try {
                    val connectIp = if (dcId == 2 || dcId == 4) {
                        KWS_DIRECT_DC24_IP
                    } else {
                        DohResolver.resolve(sni).firstOrNull()?.hostAddress ?: sni
                    }
                    return SimpleWsClient.connect(connectIp, 443, sni, "/apiws", vpnServiceRef)
                } catch (e: Exception) {
                    Log.d(TAG, "Tier 1 WS $sni failed: ${e.message}")
                }
            }
            blockedDcUntil[dcId] = now + DC_BLOCK_COOLDOWN_MS
        }

        // Tier 2: Optional Cloudflare Flexible SSL domain (`wss://kwsN.<domain>/apiws`)
        val cf = cfDomain
        if (cf.isNotEmpty()) {
            val cfSkip = failedCfUntil[cf] ?: 0L
            if (now >= cfSkip) {
                val host = "kws$dcId.$cf"
                try {
                    val ip = DohResolver.resolve(host).firstOrNull()?.hostAddress ?: host
                    return SimpleWsClient.connect(ip, 443, host, "/apiws", vpnServiceRef)
                } catch (e: Exception) {
                    Log.d(TAG, "Tier 2 CF WS $host failed: ${e.message}")
                    failedCfUntil[cf] = now + CF_DOMAIN_COOLDOWN_MS
                }
            }
        }
        return null
    }

    private fun relayOverWebSocket(
        client: Socket,
        cin: InputStream,
        cout: OutputStream,
        hs: ClientHandshake,
        relay: RelayHandshake,
        ws: SimpleWsClient
    ) {
        // First WebSocket binary frame = 64-byte relay init header
        ws.sendBinaryFrame(relay.initPacket)

        val downThread = Thread({
            try {
                while (running.get() && !client.isClosed) {
                    val frame = ws.readBinaryFrame() ?: break
                    if (frame.isEmpty()) continue
                    val plain = relay.decCipher.update(frame) ?: continue
                    val reEnc = hs.encCipher.update(plain) ?: continue
                    cout.write(reEnc)
                    cout.flush()
                }
            } catch (_: Exception) {
            } finally {
                try { client.close() } catch (_: Exception) {}
            }
        }, "TgWsDown").apply { isDaemon = true; start() }

        try {
            while (running.get() && !client.isClosed) {
                val packet = readNextMtprotoPacket(cin, hs.decCipher, hs.transport) ?: break
                val reEnc = relay.encCipher.update(packet) ?: continue
                ws.sendBinaryFrame(reEnc)
            }
        } finally {
            ws.closeQuietly()
            downThread.interrupt()
        }
    }

    private fun relayOverRawTcp(
        cin: InputStream,
        cout: OutputStream,
        uin: InputStream,
        uout: OutputStream,
        hs: ClientHandshake,
        relay: RelayHandshake
    ) {
        val downThread = Thread({
            val buf = ByteArray(16384)
            try {
                while (running.get()) {
                    val n = uin.read(buf)
                    if (n <= 0) break
                    val plain = relay.decCipher.update(buf, 0, n) ?: continue
                    val reEnc = hs.encCipher.update(plain) ?: continue
                    cout.write(reEnc)
                    cout.flush()
                }
            } catch (_: Exception) {}
        }, "TgTcpDown").apply { isDaemon = true; start() }

        val buf = ByteArray(16384)
        try {
            while (running.get()) {
                val n = cin.read(buf)
                if (n <= 0) break
                val plain = hs.decCipher.update(buf, 0, n) ?: continue
                val reEnc = relay.encCipher.update(plain) ?: continue
                uout.write(reEnc)
                uout.flush()
            }
        } finally {
            downThread.interrupt()
        }
    }

    /**
     * MTProto frame Splitter: reads one complete decrypted MTProto transport packet
     * (including its framing header) so Telegram's WebSocket gateway receives
     * exactly one MTProto message per binary WebSocket frame.
     */
    fun readNextMtprotoPacket(
        input: InputStream,
        decCipher: Cipher,
        transport: MtprotoTransport
    ): ByteArray? {
        return when (transport) {
            MtprotoTransport.ABRIDGED -> {
                val first = ByteArray(1)
                if (!tryReadFully(input, first)) return null
                val d0 = decCipher.update(first) ?: return null
                val lenByte = d0[0].toInt() and 0xFF
                val header: ByteArray
                val payloadLen: Int
                if (lenByte == 0x7F) {
                    val ext = ByteArray(3)
                    if (!tryReadFully(input, ext)) return null
                    val dExt = decCipher.update(ext) ?: return null
                    val words = (dExt[0].toInt() and 0xFF) or
                        ((dExt[1].toInt() and 0xFF) shl 8) or
                        ((dExt[2].toInt() and 0xFF) shl 16)
                    payloadLen = words * 4
                    header = byteArrayOf(d0[0], dExt[0], dExt[1], dExt[2])
                } else {
                    payloadLen = lenByte * 4
                    header = d0
                }
                if (payloadLen <= 0 || payloadLen > 4 * 1024 * 1024) return null
                val encBody = ByteArray(payloadLen)
                if (!tryReadFully(input, encBody)) return null
                val plainBody = decCipher.update(encBody) ?: return null
                header + plainBody
            }

            MtprotoTransport.INTERMEDIATE,
            MtprotoTransport.PADDED_INTERMEDIATE -> {
                val hdr = ByteArray(4)
                if (!tryReadFully(input, hdr)) return null
                val dHdr = decCipher.update(hdr) ?: return null
                val rawLen = (dHdr[0].toInt() and 0xFF) or
                    ((dHdr[1].toInt() and 0xFF) shl 8) or
                    ((dHdr[2].toInt() and 0xFF) shl 16) or
                    ((dHdr[3].toInt() and 0xFF) shl 24)
                val payloadLen = rawLen and 0x7FFFFFFF
                if (payloadLen <= 0 || payloadLen > 4 * 1024 * 1024) return null
                val encBody = ByteArray(payloadLen)
                if (!tryReadFully(input, encBody)) return null
                val plainBody = decCipher.update(encBody) ?: return null
                dHdr + plainBody
            }
        }
    }

    // ── Built-in 1-tap Self-Test (`req_pq_multi` -> `resPQ`) ─────────────

    data class SelfTestResult(
        val ok: Boolean,
        val rttMs: Long,
        val message: String
    )

    /**
     * Emulates a Telegram client connecting through our local bridge to DC2,
     * sends an unencrypted MTProto `req_pq_multi` (`0xbe7e8ef1`) RPC, and
     * verifies the `resPQ` (`0x05162463`) reply + round-trip latency.
     */
    fun selfTest(context: Context): SelfTestResult {
        val port = listeningPort
        if (!running.get() || port <= 0) {
            return SelfTestResult(false, -1, "Мост Telegram не запущен")
        }
        val sec = hexToBytes(getOrCreateSecretHex(context))
        val start = System.currentTimeMillis()
        var sock: Socket? = null
        return try {
            sock = Socket()
            sock.connect(InetSocketAddress("127.0.0.1", port), 4000)
            sock.soTimeout = 6000
            sock.tcpNoDelay = true

            // Build client obfuscated2 header with our secret (INTERMEDIATE, DC=2)
            val init = ByteArray(64)
            while (true) {
                random.nextBytes(init)
                if (isValidObfuscatedPrefix(init)) break
            }
            writeInt32BE(init, 56, TAG_INTERMEDIATE)
            init[60] = 2; init[61] = 0

            val encKey = sha256(init.copyOfRange(8, 40) + sec)
            val encIv = init.copyOfRange(40, 56)
            val rev = init.copyOfRange(8, 56).reversedArray()
            val decKey = sha256(rev.copyOfRange(0, 32) + sec)
            val decIv = rev.copyOfRange(32, 48)

            val enc = newAesCtrCipher(encKey, encIv)
            val dec = newAesCtrCipher(decKey, decIv)
            val encInit = enc.update(init)!!
            System.arraycopy(encInit, 56, init, 56, 8)

            val out = sock.getOutputStream()
            val inp = BufferedInputStream(sock.getInputStream())
            out.write(init)

            // Unencrypted MTProto req_pq_multi:
            //   auth_key_id (8B = 0) + msg_id (8B) + msg_len (4B = 20) +
            //   req_pq_multi constructor (0xbe7e8ef1 LE) + nonce (16B)
            val msgBody = ByteArray(40)
            val msgId = (System.currentTimeMillis() / 1000L) shl 32
            for (i in 0..7) msgBody[8 + i] = ((msgId ushr (i * 8)) and 0xFF).toByte()
            msgBody[16] = 20 // length = 20
            // 0xbe7e8ef1 in little-endian: f1 8e 7e be
            msgBody[20] = 0xF1.toByte(); msgBody[21] = 0x8E.toByte()
            msgBody[22] = 0x7E.toByte(); msgBody[23] = 0xBE.toByte()
            val nonce = ByteArray(16).also { random.nextBytes(it) }
            System.arraycopy(nonce, 0, msgBody, 24, 16)

            // Intermediate transport framing: 4-byte LE length (40) + body
            val framed = ByteArray(44)
            framed[0] = 40
            System.arraycopy(msgBody, 0, framed, 4, 40)
            out.write(enc.update(framed)!!)
            out.flush()

            // Read 4-byte LE length + response payload
            val respHdr = ByteArray(4)
            readFully(inp, respHdr)
            val plainHdr = dec.update(respHdr)!!
            val respLen = ((plainHdr[0].toInt() and 0xFF) or
                ((plainHdr[1].toInt() and 0xFF) shl 8) or
                ((plainHdr[2].toInt() and 0xFF) shl 16) or
                ((plainHdr[3].toInt() and 0xFF) shl 24)) and 0x7FFFFFFF

            if (respLen < 24 || respLen > 4096) {
                return SelfTestResult(false, System.currentTimeMillis() - start, "Некорректный ответ ($respLen Б)")
            }
            val respEnc = ByteArray(respLen)
            readFully(inp, respEnc)
            val respPlain = dec.update(respEnc)!!
            // Check resPQ constructor at offset 20..23: 0x05162463 LE -> 63 24 16 05
            val ctor = (respPlain[20].toInt() and 0xFF) or
                ((respPlain[21].toInt() and 0xFF) shl 8) or
                ((respPlain[22].toInt() and 0xFF) shl 16) or
                ((respPlain[23].toInt() and 0xFF) shl 24)
            val rtt = System.currentTimeMillis() - start
            if (ctor == 0x05162463) {
                SelfTestResult(true, rtt, "DC2 resPQ ОК (${rtt} мс)")
            } else {
                SelfTestResult(false, rtt, "Неожиданный конструктор 0x${ctor.toString(16)}")
            }
        } catch (e: Exception) {
            SelfTestResult(false, System.currentTimeMillis() - start, e.message ?: "Ошибка подключения")
        } finally {
            try { sock?.close() } catch (_: Exception) {}
        }
    }

    // ── Foreign VPN detection ────────────────────────────────────────────

    private fun isForeignVpnActive(): Boolean {
        val ctx = appContextRef ?: return false
        if (VpnStateStore.current.isRunning) return false
        return try {
            val cm = ctx.getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager
                ?: return false
            val net = cm.activeNetwork ?: return false
            val caps = cm.getNetworkCapabilities(net) ?: return false
            caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)
        } catch (_: Exception) {
            false
        }
    }

    private fun openProtectedTcp(host: String, port: Int): Socket {
        val s = Socket()
        vpnServiceRef?.protect(s)
        s.tcpNoDelay = true
        s.soTimeout = READ_TIMEOUT_MS
        s.connect(InetSocketAddress(host, port), CONNECT_TIMEOUT_MS)
        return s
    }

    // ── Minimal RFC 6455 Binary WebSocket Client over TLS ────────────────

    private class SimpleWsClient(
        private val rawSocket: Socket,
        private val tlsSocket: SSLSocket,
        private val inp: BufferedInputStream,
        private val out: OutputStream
    ) {
        private val writeLock = Any()

        fun sendBinaryFrame(payload: ByteArray) = sendFrame(0x02, payload)

        private fun sendFrame(opcode: Int, payload: ByteArray) {
            synchronized(writeLock) {
                val maskKey = ByteArray(4).also { random.nextBytes(it) }
                val hdr = ByteArrayOutputStream(14)
                hdr.write(0x80 or (opcode and 0x0F))
                when {
                    payload.size < 126 -> hdr.write(0x80 or payload.size)
                    payload.size <= 65535 -> {
                        hdr.write(0x80 or 126)
                        hdr.write((payload.size ushr 8) and 0xFF)
                        hdr.write(payload.size and 0xFF)
                    }
                    else -> {
                        hdr.write(0x80 or 127)
                        val len = payload.size.toLong()
                        for (i in 7 downTo 0) hdr.write(((len ushr (i * 8)) and 0xFF).toInt())
                    }
                }
                hdr.write(maskKey)
                val masked = ByteArray(payload.size)
                for (i in payload.indices) {
                    masked[i] = (payload[i].toInt() xor maskKey[i and 3].toInt()).toByte()
                }
                out.write(hdr.toByteArray())
                out.write(masked)
                out.flush()
            }
        }

        fun readBinaryFrame(): ByteArray? {
            val acc = ByteArrayOutputStream()
            while (true) {
                val b0 = inp.read()
                if (b0 < 0) return null
                val b1 = inp.read()
                if (b1 < 0) return null

                val fin = (b0 and 0x80) != 0
                val opcode = b0 and 0x0F
                val masked = (b1 and 0x80) != 0
                var len = (b1 and 0x7F).toLong()
                if (len == 126L) {
                    val e = ByteArray(2)
                    readFully(inp, e)
                    len = (((e[0].toInt() and 0xFF) shl 8) or (e[1].toInt() and 0xFF)).toLong()
                } else if (len == 127L) {
                    val e = ByteArray(8)
                    readFully(inp, e)
                    len = 0L
                    for (i in 0..7) len = (len shl 8) or (e[i].toInt() and 0xFF).toLong()
                }
                if (len < 0 || len > 8 * 1024 * 1024) throw IOException("WS frame too large: $len")

                val maskKey = if (masked) ByteArray(4).also { readFully(inp, it) } else null
                val data = ByteArray(len.toInt())
                if (data.isNotEmpty()) readFully(inp, data)
                if (maskKey != null) {
                    for (i in data.indices) {
                        data[i] = (data[i].toInt() xor maskKey[i and 3].toInt()).toByte()
                    }
                }

                when (opcode) {
                    0x08 -> return null // Close
                    0x09 -> {
                        // Ping -> reply with Pong
                        try { sendFrame(0x0A, data) } catch (_: Exception) {}
                        continue
                    }
                    0x0A -> continue // Pong
                    0x00, 0x01, 0x02 -> {
                        acc.write(data)
                        if (fin) return acc.toByteArray()
                    }
                }
            }
        }

        fun closeQuietly() {
            try { tlsSocket.close() } catch (_: Exception) {}
            try { rawSocket.close() } catch (_: Exception) {}
        }

        companion object {
            fun connect(
                connectIp: String,
                port: Int,
                sniHost: String,
                path: String,
                vpnService: VpnService?
            ): SimpleWsClient {
                val raw = Socket()
                vpnService?.protect(raw)
                raw.tcpNoDelay = true
                raw.soTimeout = READ_TIMEOUT_MS
                raw.connect(InetSocketAddress(connectIp, port), CONNECT_TIMEOUT_MS)

                val factory = SSLSocketFactory.getDefault() as SSLSocketFactory
                val tls = factory.createSocket(raw, sniHost, port, true) as SSLSocket
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.N) {
                    val params = tls.sslParameters
                    params.serverNames = listOf(SNIHostName(sniHost))
                    tls.sslParameters = params
                }
                tls.soTimeout = READ_TIMEOUT_MS
                tls.startHandshake()

                val keyBytes = ByteArray(16).also { random.nextBytes(it) }
                val wsKey = Base64.encodeToString(keyBytes, Base64.NO_WRAP)
                val req = buildString {
                    append("GET $path HTTP/1.1\r\n")
                    append("Host: $sniHost\r\n")
                    append("Upgrade: websocket\r\n")
                    append("Connection: Upgrade\r\n")
                    append("Sec-WebSocket-Key: $wsKey\r\n")
                    append("Sec-WebSocket-Version: 13\r\n")
                    append("Sec-WebSocket-Protocol: binary\r\n")
                    append("Origin: https://web.telegram.org\r\n")
                    append("User-Agent: Mozilla/5.0 (Linux; Android 14) Chrome/131.0.0.0 Mobile Safari/537.36\r\n")
                    append("\r\n")
                }
                val out = tls.outputStream
                out.write(req.toByteArray(Charsets.US_ASCII))
                out.flush()

                val inp = BufferedInputStream(tls.inputStream)
                val statusLine = readHttpLine(inp) ?: throw IOException("Empty WS upgrade response")
                if (!statusLine.contains(" 101 ")) {
                    throw IOException("WS upgrade rejected: $statusLine")
                }
                // Drain remaining HTTP response headers
                while (true) {
                    val line = readHttpLine(inp) ?: break
                    if (line.isEmpty()) break
                }
                return SimpleWsClient(raw, tls, inp, out)
            }

            private fun readHttpLine(inp: InputStream): String? {
                val buf = ByteArrayOutputStream(128)
                while (true) {
                    val c = inp.read()
                    if (c < 0) return if (buf.size() == 0) null else buf.toString("ISO-8859-1")
                    if (c == '\n'.code) break
                    if (c != '\r'.code) buf.write(c)
                }
                return buf.toString("ISO-8859-1")
            }
        }
    }

    // ── Crypto & byte helpers ────────────────────────────────────────────

    private fun newAesCtrCipher(key: ByteArray, iv: ByteArray): Cipher {
        val cipher = Cipher.getInstance("AES/CTR/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(key, "AES"), IvParameterSpec(iv))
        return cipher
    }

    private fun sha256(data: ByteArray): ByteArray =
        MessageDigest.getInstance("SHA-256").digest(data)

    private fun readInt32BE(b: ByteArray, off: Int): Int =
        ((b[off].toInt() and 0xFF) shl 24) or
            ((b[off + 1].toInt() and 0xFF) shl 16) or
            ((b[off + 2].toInt() and 0xFF) shl 8) or
            (b[off + 3].toInt() and 0xFF)

    private fun writeInt32BE(b: ByteArray, off: Int, v: Int) {
        b[off] = ((v ushr 24) and 0xFF).toByte()
        b[off + 1] = ((v ushr 16) and 0xFF).toByte()
        b[off + 2] = ((v ushr 8) and 0xFF).toByte()
        b[off + 3] = (v and 0xFF).toByte()
    }

    private fun readFully(inp: InputStream, dst: ByteArray) {
        if (!tryReadFully(inp, dst)) throw EOFException("Unexpected EOF")
    }

    private fun tryReadFully(inp: InputStream, dst: ByteArray): Boolean {
        var off = 0
        while (off < dst.size) {
            val n = inp.read(dst, off, dst.size - off)
            if (n <= 0) return false
            off += n
        }
        return true
    }

    private fun bytesToHex(bytes: ByteArray): String =
        bytes.joinToString("") { "%02x".format(it) }

    private fun hexToBytes(hex: String): ByteArray {
        val out = ByteArray(hex.length / 2)
        for (i in out.indices) {
            out[i] = hex.substring(i * 2, i * 2 + 2).toInt(16).toByte()
        }
        return out
    }
}
