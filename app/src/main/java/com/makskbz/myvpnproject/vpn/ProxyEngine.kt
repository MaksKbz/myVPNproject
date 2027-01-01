package com.makskbz.myvpnproject.vpn

import android.content.Context
import android.net.VpnService
import android.util.Log
import java.io.File

/**
 * Snapshot of lock-free atomic telemetry counters exported from native ciadpi_jni.
 */
data class NativeStats(
    val totalConns: Long = 0,
    val activeConns: Long = 0,
    val desyncConns: Long = 0,
    val directConns: Long = 0,
    val decoyConns: Long = 0,
    val decoyOk: Long = 0,
    val autoReconnCount: Long = 0,
    val deadHostsSkipped: Long = 0,
    val errorConns: Long = 0,
    val bytesIn: Long = 0,
    val bytesOut: Long = 0,
    val autoBlacklistAdded: Long = 0
)

/**
 * ProxyEngine — Kotlin JNI bridge for VPN_KBZMAX v4.0 CIS-MAX.
 *
 * Native data plane:
 *   TUN fd -> tun2socks (badvpn + lwIP)
 *     |- UDP/443 (QUIC)  -> dropped (fast TCP/TLS fallback)
 *     |- UDP/53  (DNS)   -> LocalDohServer (RFC 8484 binary DoH, keep-alive, protect())
 *     '- TCP/UDP         -> SOCKS5 127.0.0.1:1080 -> ciadpi (multi-group auto-reconnect,
 *                           same-source-port TCP decoy, DeadHosts, selective auto-blacklist)
 */
object ProxyEngine {

    private const val TAG = "ProxyEngine"
    const val AUTO_BLACKLIST_FILENAME = "auto_blacklist.txt"

    @Volatile private var nativeLibsLoaded = false

    init {
        try {
            System.loadLibrary("ciadpi_jni")
            System.loadLibrary("tun2socks_jni")
            nativeLibsLoaded = true
            Log.i(TAG, "Native libraries loaded successfully")
        } catch (e: UnsatisfiedLinkError) {
            Log.w(TAG, "Native libs not available: ${e.message}")
        }
    }

    fun installCrashHandler(context: Context) {
        if (!nativeLibsLoaded) return
        val path = CrashLogger.nativeCrashLogPath(context)
        try {
            installCrashHandler(path)
            Log.i(TAG, "Native crash handler installed (ciadpi_jni.so)")
        } catch (e: Exception) {
            Log.w(TAG, "Failed to install native crash handler (ciadpi_jni.so): ${e.message}")
        }
        try {
            installCrashHandlerTun2socks(path)
            Log.i(TAG, "Native crash handler installed (tun2socks_jni.so)")
        } catch (e: Exception) {
            Log.w(TAG, "Failed to install native crash handler (tun2socks_jni.so): ${e.message}")
        }
    }

    fun start(
        tunFd: Int,
        config: BypassConfig,
        vpnService: VpnService,
        ipv6Enabled: Boolean = true
    ): Boolean {
        if (!nativeLibsLoaded) {
            Log.e(TAG, "Native libraries not loaded — cannot start native engine")
            return false
        }

        Log.i(TAG, "Starting native engine v4.0: preset=${config.presetName} port=${config.socksPort} " +
                "doh=${config.dnsInterceptEnabled} decoy=${config.decoyEnabled} " +
                "deadHosts=${config.deadHostsEnabled} selective=${config.selectiveBypassEnabled}")

        val protectPath = File(vpnService.filesDir, "protect_path").absolutePath
        val protectServerOk = try {
            ProtectSocketServer.start(protectPath, vpnService)
        } catch (e: Exception) {
            Log.e(TAG, "ProtectSocketServer.start() threw: ${e.message}", e)
            false
        }
        if (!protectServerOk) {
            Log.w(TAG, "ProtectSocketServer failed to start — outbound sockets NOT protected")
        }

        // Stage 2: Start RFC 8484 binary LocalDohServer for native UDP:53 interception.
        val localDohPort = if (config.dnsInterceptEnabled) {
            try {
                LocalDohServer.start(vpnService, ipv6Enabled)
            } catch (e: Exception) {
                Log.w(TAG, "LocalDohServer failed to start: ${e.message}")
                0
            }
        } else 0

        val autoBlacklistPath = File(vpnService.filesDir, AUTO_BLACKLIST_FILENAME).absolutePath

        val effectiveSocksPort = if (config.ephemeralSocksPort) {
            allocateEphemeralPort(config.socksPort)
        } else {
            config.socksPort
        }
        activeSocksPort = effectiveSocksPort

        val splitPosNum = config.splitPosition?.let { Regex("""\d+""").find(it)?.value?.toIntOrNull() }
            ?: config.oobPosition?.let { Regex("""\d+""").find(it)?.value?.toIntOrNull() }
            ?: 1
        val disorder = if (config.disorderPosition != null) 1 else 0

        // Step 1: Start ciadpi (SOCKS5 + multi-group auto-reconnect + decoy + DeadHosts + auto-blacklist)
        val ciadpiResult = ciadpiStart(
            socksPort         = effectiveSocksPort,
            splitPos          = splitPosNum,
            disorder          = disorder,
            fakeEnabled       = config.fakeEnabled,
            fakeTtl           = config.fakeTtl,
            dropSack          = config.dropSack,
            autoMode          = config.autoMode ?: "",
            splitPosStr       = config.splitPosition ?: config.disorderPosition ?: "1",
            oobPosStr         = config.oobPosition ?: "",
            tlsRecStr         = config.tlsRec ?: "",
            modHttpStr        = config.modHttp ?: "",
            udpFakeCount      = config.udpFakeCount ?: 0,
            protectPath       = if (protectServerOk) protectPath else "",
            ipv6Enabled       = ipv6Enabled,
            decoyEnabled      = config.decoyEnabled,
            deadHostsEnabled  = config.deadHostsEnabled,
            selectiveBypass   = config.selectiveBypassEnabled,
            autoBlacklistPath = autoBlacklistPath
        )
        if (ciadpiResult < 0) {
            Log.e(TAG, "ciadpi failed to start (rc=$ciadpiResult)")
            LocalDohServer.stop()
            return false
        }

        // Step 2: Start tun2socks (TUN -> SOCKS5 + UDP:53 -> LocalDohServer)
        val tun2socksResult = tun2socksStart(
            tunFd        = tunFd,
            socksPort    = effectiveSocksPort,
            tunAddr      = "10.0.0.2",
            tunGw        = "10.0.0.1",
            tunPrefix    = 24,
            tunIp6Addr   = "fd00:1:fd00:1:fd00:1:fd00:2",
            ipv6Enabled  = ipv6Enabled,
            localDohPort = localDohPort
        )
        if (tun2socksResult < 0) {
            Log.e(TAG, "tun2socks failed to start (rc=$tun2socksResult)")
            try { ciadpiStop() } catch (_: Exception) {}
            LocalDohServer.stop()
            return false
        }

        Log.i(TAG, "Native engine v4.5 active: tun2socks(doh=$localDohPort) + ciadpi(port=$effectiveSocksPort)")
        return true
    }

    @Volatile
    var activeSocksPort: Int = 1080
        private set

    /**
     * Picks an unused random high loopback port so third-party antifraud SDKs
     * probing standard `127.0.0.1:1080` cannot fingerprint a local SOCKS5 proxy.
     */
    fun allocateEphemeralPort(fallback: Int = 1080): Int {
        return try {
            java.net.ServerSocket().use { ss ->
                ss.reuseAddress = true
                ss.bind(java.net.InetSocketAddress("127.0.0.1", 0))
                val port = ss.localPort
                if (port in 1024..65535) port else fallback
            }
        } catch (e: Exception) {
            Log.w(TAG, "allocateEphemeralPort failed, using $fallback: ${e.message}")
            fallback
        }
    }

    /**
     * Adds a normalized domain into the running native auto-blacklist (and disk).
     * When the native engine is stopped, persists directly to `auto_blacklist.txt`
     * using atomic tmp + fsync + rename so it is picked up on next start.
     */
    fun addUserBlacklistDomain(context: Context, rawInput: String): String? {
        val norm = DomainNormalizer.normalize(rawInput) ?: return null
        if (nativeLibsLoaded) {
            try {
                if (ciadpiAddBlacklistDomain(norm)) return norm
            } catch (_: Exception) {}
        }
        val existing = readUserBlacklist(context).toMutableSet()
        if (existing.add(norm)) {
            writeUserBlacklistAtomic(context, existing.toList())
        }
        return norm
    }

    fun readUserBlacklist(context: Context): List<String> {
        val file = File(context.filesDir, AUTO_BLACKLIST_FILENAME)
        val source = when {
            file.exists() && file.length() > 0 -> file
            else -> File(context.filesDir, "$AUTO_BLACKLIST_FILENAME.bak").takeIf { it.exists() }
        } ?: return emptyList()
        return try {
            source.readLines()
                .mapNotNull { DomainNormalizer.normalize(it) }
                .distinct()
        } catch (_: Exception) {
            emptyList()
        }
    }

    fun importUserBlacklist(context: Context, rawText: String): Pair<Int, Int> {
        val (valid, skipped) = DomainNormalizer.normalizeBulk(rawText)
        if (valid.isEmpty()) return Pair(0, skipped)
        val merged = linkedSetOf<String>()
        merged.addAll(readUserBlacklist(context))
        var addedCount = 0
        for (d in valid) {
            if (merged.add(d)) {
                addedCount++
                if (nativeLibsLoaded) {
                    try { ciadpiAddBlacklistDomain(d) } catch (_: Exception) {}
                }
            }
        }
        writeUserBlacklistAtomic(context, merged.toList())
        return Pair(addedCount, skipped)
    }

    private fun writeUserBlacklistAtomic(context: Context, domains: List<String>) {
        val target = File(context.filesDir, AUTO_BLACKLIST_FILENAME)
        val tmp = File(context.filesDir, "$AUTO_BLACKLIST_FILENAME.tmp")
        val bak = File(context.filesDir, "$AUTO_BLACKLIST_FILENAME.bak")
        try {
            java.io.FileOutputStream(tmp).use { fos ->
                fos.write(domains.joinToString("\n", postfix = if (domains.isEmpty()) "" else "\n").toByteArray(Charsets.UTF_8))
                fos.flush()
                fos.fd.sync()
            }
            if (target.exists()) {
                try { target.copyTo(bak, overwrite = true) } catch (_: Exception) {}
            }
            if (!tmp.renameTo(target)) {
                tmp.copyTo(target, overwrite = true)
                tmp.delete()
            }
        } catch (e: Exception) {
            Log.w(TAG, "writeUserBlacklistAtomic failed: ${e.message}")
            try { tmp.delete() } catch (_: Exception) {}
        }
    }

    fun setActiveDecoySni(sni: String) {
        if (!nativeLibsLoaded || sni.isBlank()) return
        try {
            ciadpiSetDecoySni(sni)
        } catch (e: Exception) {
            Log.w(TAG, "setActiveDecoySni failed: ${e.message}")
        }
    }

    fun getNativeStats(): NativeStats? {
        if (!nativeLibsLoaded) return null
        return try {
            val raw = ciadpiGetStats() ?: return null
            if (raw.size < 12) return null
            NativeStats(
                totalConns         = raw[0],
                activeConns        = raw[1],
                desyncConns        = raw[2],
                directConns        = raw[3],
                decoyConns         = raw[4],
                decoyOk            = raw[5],
                autoReconnCount    = raw[6],
                deadHostsSkipped   = raw[7],
                errorConns         = raw[8],
                bytesIn            = raw[9],
                bytesOut           = raw[10],
                autoBlacklistAdded = raw[11]
            )
        } catch (_: Exception) {
            null
        }
    }

    external fun isNativeTun2socksBuilt(): Boolean

    fun stop() {
        if (!nativeLibsLoaded) return
        Log.i(TAG, "Stopping native engine")
        try { tun2socksStop() } catch (e: Exception) { Log.w(TAG, "tun2socksStop error", e) }
        try { ciadpiStop() } catch (e: Exception) { Log.w(TAG, "ciadpiStop error", e) }
        try { LocalDohServer.stop() } catch (e: Exception) { Log.w(TAG, "LocalDohServer stop error", e) }
        try { ProtectSocketServer.stop() } catch (e: Exception) { Log.w(TAG, "ProtectSocketServer stop error", e) }
        Log.i(TAG, "Native engine stopped")
    }

    // ── JNI declarations: ciadpi ──────────────────────────────────────

    private external fun ciadpiStart(
        socksPort:         Int,
        splitPos:          Int,
        disorder:          Int,
        fakeEnabled:       Boolean,
        fakeTtl:           Int,
        dropSack:          Boolean,
        autoMode:          String,
        splitPosStr:       String,
        oobPosStr:         String,
        tlsRecStr:         String,
        modHttpStr:        String,
        udpFakeCount:      Int,
        protectPath:       String,
        ipv6Enabled:       Boolean,
        decoyEnabled:      Boolean,
        deadHostsEnabled:  Boolean,
        selectiveBypass:   Boolean,
        autoBlacklistPath: String
    ): Int

    private external fun ciadpiStop()

    private external fun ciadpiSetDecoySni(sni: String)

    private external fun ciadpiGetStats(): LongArray?

    private external fun ciadpiAddBlacklistDomain(domain: String): Boolean

    @Suppress("unused")
    private external fun ciadpiVersion(): String

    private external fun installCrashHandler(logPath: String)

    private external fun installCrashHandlerTun2socks(logPath: String)

    // ── JNI declarations: tun2socks ───────────────────────────────────

    private external fun tun2socksStart(
        tunFd:        Int,
        socksPort:    Int,
        tunAddr:      String,
        tunGw:        String,
        tunPrefix:    Int,
        tunIp6Addr:   String,
        ipv6Enabled:  Boolean,
        localDohPort: Int
    ): Int

    private external fun tun2socksStop()
}
