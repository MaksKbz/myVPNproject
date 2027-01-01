package com.makskbz.myvpnproject.vpn

import android.content.Context
import java.net.InetSocketAddress
import java.net.Socket

/**
 * NetworkDiagnostics — VPN_KBZMAX v4.5 CIS-MAX
 *
 * Self-diagnostics engine ("Проверить сеть", inspired by LinFix) that pinpoints
 * the exact layer where traffic is blocked or degraded:
 *   1. Android Private DNS override check (warns if system DoT bypasses ECS DoH).
 *   2. Encrypted DoH / ECS resolver health & latency (Google-ECS, Quad9-ECS,
 *      AdGuard, Cloudflare).
 *   3. Site access classification (`OK`, `DNS_FAIL`, `IP_BLOCK`, `SNI_BLOCK`,
 *      `FREEZE_16KB`, `SLOW`) including a Post-Quantum ClientHello check and
 *      real >24 KB payload transfer through active SOCKS5.
 *   4. Telegram 5 DC TCP:443 reachability + local `TelegramWsBridge.selfTest()`.
 */
object NetworkDiagnostics {

    enum class SiteVerdict(val labelRu: String) {
        OK("Доступен"),
        SLOW("Медленно"),
        DNS_FAIL("Ошибка DNS"),
        IP_BLOCK("Блок по IP"),
        SNI_BLOCK("Блок по SNI/TLS"),
        FREEZE_16KB("Заморозка 16 КБ")
    }

    data class DohCheck(
        val name: String,
        val ip: String,
        val supportsEcs: Boolean,
        val ok: Boolean,
        val rttMs: Long
    )

    data class SiteCheck(
        val name: String,
        val url: String,
        val verdict: SiteVerdict,
        val detail: String
    )

    data class TelegramDcCheck(
        val dcId: Int,
        val ip: String,
        val ok: Boolean,
        val rttMs: Long
    )

    data class DiagnosticReport(
        val networkKey: String,
        val vpnRunning: Boolean,
        val activePreset: String,
        val activeSocksPort: Int,
        val privateDns: NetworkStrategyCache.PrivateDnsStatus,
        val dohChecks: List<DohCheck>,
        val pqHandshakeOk: Boolean?,
        val siteChecks: List<SiteCheck>,
        val telegramDcs: List<TelegramDcCheck>,
        val telegramBridgeTest: TelegramWsBridge.SelfTestResult?
    ) {
        fun formatText(): String = buildString {
            append("=== Диагностика сети VPN_KBZMAX v4.5 ===\n")
            append("Сеть: $networkKey • VPN: ${if (vpnRunning) "активен ($activePreset)" else "выключен"}\n")
            if (privateDns.active) {
                append("⚠ Private DNS Android включён (${privateDns.serverName ?: "авто"}) — может перехватывать DNS мимо ECS DoH!\n")
            } else {
                append("✓ Системный Private DNS не конфликтует\n")
            }

            append("\n[1] DoH-резолверы (ECS-приоритет):\n")
            for (d in dohChecks) {
                val mark = if (d.ok) "✓" else "✗"
                val ecsTag = if (d.supportsEcs) "ECS" else "без ECS"
                append("  $mark ${d.name} (${d.ip}, $ecsTag): ${if (d.ok) "${d.rttMs} мс" else "недоступен"}\n")
            }

            if (pqHandshakeOk != null) {
                val mark = if (pqHandshakeOk) "✓" else "✗"
                append("\n[2] Постквантовый ClientHello Chrome (1.8 КБ): $mark ${if (pqHandshakeOk) "проходит" else "ошибка"}\n")
            }

            append("\n[3] Проверка сайтов и заморозки 16 КБ:\n")
            for (s in siteChecks) {
                val mark = when (s.verdict) {
                    SiteVerdict.OK -> "✓"
                    SiteVerdict.SLOW -> "~"
                    else -> "✗"
                }
                append("  $mark ${s.name}: ${s.verdict.labelRu} (${s.detail})\n")
            }

            append("\n[4] Дата-центры Telegram (TCP:443):\n")
            for (dc in telegramDcs) {
                val mark = if (dc.ok) "✓" else "✗"
                append("  $mark DC${dc.dcId} (${dc.ip}): ${if (dc.ok) "${dc.rttMs} мс" else "недоступен"}\n")
            }
            if (telegramBridgeTest != null) {
                val mark = if (telegramBridgeTest.ok) "✓" else "✗"
                append("  $mark Мост Telegram (MTProto→WS): ${telegramBridgeTest.message}\n")
            }
        }
    }

    /**
     * Runs the full step-by-step diagnostic suite on a background thread.
     */
    fun runFullCheck(
        context: Context,
        onProgress: ((String) -> Unit)? = null
    ): DiagnosticReport {
        val netKey = NetworkStrategyCache.currentNetworkKey(context)
        val vpnRunning = VpnStateStore.current.isRunning
        val socksPort = if (vpnRunning) ProxyEngine.activeSocksPort else -1
        val activePreset = VpnStateStore.current.activePreset

        onProgress?.invoke("Проверка Private DNS и DoH…")
        val privateDns = NetworkStrategyCache.detectPrivateDns(context)
        val dohChecks = DohResolver.providersList().map { p ->
            val (ok, rtt) = DohResolver.probeProvider(p)
            DohCheck(p.name, p.ip, p.supportsEcs, ok, rtt)
        }

        val pqOk = if (vpnRunning && socksPort > 0) {
            onProgress?.invoke("Проверка постквантового TLS Chrome…")
            StrategyAutoTuner.probePostQuantumHandshakeViaSocks(socksPort, "www.youtube.com").first
        } else null

        onProgress?.invoke("Проверка сайтов и порога 16 КБ…")
        val targets = listOf(
            Triple("YouTube (медиа >20 КБ)", "https://i.ytimg.com/vi/jNQXAC9IVRw/hqdefault.jpg", 18 * 1024),
            Triple("Cloudflare (32 КБ тест)", "https://speed.cloudflare.com/__down?bytes=32768", 24 * 1024),
            Triple("Discord API", "https://discord.com/api/v10/gateway", 20)
        )
        val siteChecks = targets.map { (name, url, minBytes) ->
            classifySite(name, url, if (socksPort > 0) socksPort else null, minBytes)
        }

        onProgress?.invoke("Проверка дата-центров Telegram…")
        val tgDcs = listOf(1, 2, 3, 4, 5).map { dc ->
            val ip = TelegramWsBridge.DC_IPS[dc]!!
            val (ok, rtt) = probeTcp(ip, 443, 2500)
            TelegramDcCheck(dc, ip, ok, rtt)
        }
        val tgBridgeRes = if (TelegramWsBridge.isRunning()) {
            onProgress?.invoke("Проверка локального моста Telegram…")
            TelegramWsBridge.selfTest(context)
        } else null

        return DiagnosticReport(
            networkKey = netKey,
            vpnRunning = vpnRunning,
            activePreset = activePreset,
            activeSocksPort = socksPort,
            privateDns = privateDns,
            dohChecks = dohChecks,
            pqHandshakeOk = pqOk,
            siteChecks = siteChecks,
            telegramDcs = tgDcs,
            telegramBridgeTest = tgBridgeRes
        )
    }

    internal fun classifySite(
        name: String,
        urlStr: String,
        socksPort: Int?,
        minBytes: Int
    ): SiteCheck {
        val host = try { java.net.URL(urlStr).host } catch (_: Exception) { return SiteCheck(name, urlStr, SiteVerdict.DNS_FAIL, "некорректный URL") }

        // Step 1: DNS resolution via DoH
        val ips = try { DohResolver.resolve(host) } catch (_: Exception) { emptyList() }
        if (ips.isEmpty()) {
            return SiteCheck(name, urlStr, SiteVerdict.DNS_FAIL, "не удалось разрешить $host")
        }

        // Step 2: Real HTTP(S) payload test (through SOCKS5 if VPN is active)
        val payload = StrategyAutoTuner.probePayloadViaSocks(urlStr, socksPort, minExpectedBytes = minBytes)
        if (payload.ok) {
            val verdict = if (payload.elapsedMs > 4000) SiteVerdict.SLOW else SiteVerdict.OK
            return SiteCheck(name, urlStr, verdict, "${payload.bytesReceived / 1024} КБ за ${payload.elapsedMs} мс")
        }
        if (payload.suspected16KbFreeze) {
            return SiteCheck(name, urlStr, SiteVerdict.FREEZE_16KB, "обрыв на ${payload.bytesReceived} Б")
        }

        // Step 3: Differentiate IP block vs SNI/TLS block via raw TCP:443
        val ip = ips.first().hostAddress ?: return SiteCheck(name, urlStr, SiteVerdict.DNS_FAIL, "нет IP")
        val (tcpOk, tcpRtt) = probeTcp(ip, 443, 2500)
        return if (!tcpOk) {
            SiteCheck(name, urlStr, SiteVerdict.IP_BLOCK, "TCP:443 к $ip недоступен")
        } else {
            SiteCheck(name, urlStr, SiteVerdict.SNI_BLOCK, "TCP ОК (${tcpRtt} мс), но TLS/HTTPS сброшен")
        }
    }

    private fun probeTcp(ip: String, port: Int, timeoutMs: Int): Pair<Boolean, Long> {
        val start = System.currentTimeMillis()
        var s: Socket? = null
        return try {
            s = Socket()
            s.connect(InetSocketAddress(ip, port), timeoutMs)
            Pair(true, System.currentTimeMillis() - start)
        } catch (_: Exception) {
            Pair(false, System.currentTimeMillis() - start)
        } finally {
            try { s?.close() } catch (_: Exception) {}
        }
    }
}
