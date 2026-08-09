package com.makskbz.myvpnproject.vpn

import android.net.VpnService
import android.util.Log
import java.io.BufferedReader
import java.io.InputStreamReader
import java.io.OutputStream
import java.net.InetSocketAddress
import java.net.Socket
import java.net.URL
import java.security.SecureRandom
import javax.net.ssl.SSLSocketFactory

/**
 * DecoyTrafficGenerator — v3.9 CIS-MAX
 *
 * Идея — из статьи "Что видит DPI, и что мы попробовали у него отобрать"
 * (habr.com/ru/articles/1068156/): наблюдатель классифицирует не
 * отдельный пакет, а СОВОКУПНОСТЬ сетевой активности устройства. Если
 * классификация учитывает не только один flow, а агрегированное
 * поведение клиента, наличие обычного, ничем не примечательного
 * фонового HTTPS-трафика к популярным CDN делает эту общую картину
 * менее однозначной, чем полное отсутствие какого-либо трафика между
 * редкими всплесками реальной активности пользователя.
 *
 * ВАЖНАЯ ОГОВОРКА (в отличие от статьи): у авторов статьи decoy-трафик
 * идёт ЧЕРЕЗ их собственную туннельную инфраструктуру (тот же control/
 * exit-узел, что и реальные данные) — там он реально "разбавляет"
 * наблюдаемый на туннельном соединении паттерн. В нашей архитектуре нет
 * собственного сервера: настоящий трафик пользователя и так уходит
 * напрямую к целевому сайту через локальную DPI-обфускацию (split/
 * disorder/oob/fake), а не через промежуточный узел. Decoy-запросы
 * здесь идут В ОБХОД ciadpi/tun2socks напрямую с реального сетевого
 * интерфейса устройства (через VpnService.protect(), тот же приём, что
 * и в NetworkProfileDetector.detect()) — они увеличивают ОБЩИЙ фон
 * обычных HTTPS-подключений с устройства во время активной VPN-сессии,
 * что усложняет DPI-оператору попытки построить профиль "устройство,
 * которое ничего не делает в интернете, кроме одного подозрительного
 * туннеля" — особенно полезно в первые секунды после включения VPN,
 * когда ещё не накопился обычный фоновый трафик системных приложений.
 *
 * Реализовано ТОЛЬКО как дополнительный маскирующий фон — НЕ является
 * частью пути реального трафика пользователя и не влияет на работу
 * ciadpi/tun2socks при отказе (все ошибки просто логируются и
 * игнорируются).
 */
object DecoyTrafficGenerator {

    private const val TAG = "DecoyTrafficGenerator"
    private const val CONNECT_TIMEOUT_MS = 4000
    private const val READ_TIMEOUT_MS = 4000
    private const val HTTPS_PORT = 443

    // Настоящие HTTPS-эндпоинты крупных CDN/сервисов — обычные лёгкие
    // GET-запросы, которые выглядят как рутинная фоновая активность
    // операционной системы/приложений (favicon, generate_204, connectivity-
    // check и т.п.), а не как признак работы VPN-клиента.
    private val DECOY_URLS = listOf(
        "https://www.google.com/generate_204",
        "https://connectivitycheck.gstatic.com/generate_204",
        "https://www.cloudflare.com/cdn-cgi/trace",
        "https://www.microsoft.com/favicon.ico",
        "https://www.apple.com/favicon.ico",
        "https://www.wikipedia.org/favicon.ico"
    )

    private const val DEFAULT_USER_AGENT =
        "Mozilla/5.0 (Linux; Android 14) AppleWebKit/537.36 (KHTML, like Gecko) " +
        "Chrome/124.0.0.0 Mobile Safari/537.36"

    @Volatile private var running = false
    @Volatile private var thread: Thread? = null
    private val random = SecureRandom()

    /**
     * Запускает фоновую генерацию decoy-трафика на время работы VPN.
     * Каждый запрос выполняется через protect()-нутый TCP-сокет с TLS
     * поверх (SSLSocketFactory.createSocket(protectedSocket, ...)), чтобы
     * гарантированно не зациклиться через собственный TUN — TLS-слой
     * накладывается на уже защищённый, ещё не подключённый сокет ДО
     * фактического connect(), поэтому HttpsURLConnection здесь не
     * подходит (не даёт доступа к сокету до его установления).
     *
     * v3.9 CIS-MAX: интервалы между запросами НАМЕРЕННО случайны
     * (pacing/джиттер — идея из той же статьи: "форма потока во
     * времени" сама по себе наблюдаемый признак; фиксированный период
     * между decoy-запросами создал бы СВОЙ отдельный узнаваемый паттерн
     * вместо маскировки).
     */
    fun start(vpnService: VpnService) {
        if (running) return
        running = true
        thread = Thread({
            try {
                // Небольшая случайная начальная задержка — decoy-трафик
                // не должен начинаться идеально синхронно с установкой
                // VPN-туннеля на КАЖДОМ запуске, это тоже узнаваемый
                // паттерн по времени.
                Thread.sleep(randomDelayMs(500, 2500))
                while (running) {
                    val urlString = DECOY_URLS[random.nextInt(DECOY_URLS.size)]
                    sendOne(vpnService, urlString)
                    if (!running) break
                    // Джиттер 8-25 секунд между decoy-запросами — не
                    // строго периодично, ближе к тому, как обычные
                    // приложения на телефоне сами по себе стучатся в
                    // сеть (push, синхронизация, телеметрия и т.п.).
                    Thread.sleep(randomDelayMs(8000, 25000))
                }
            } catch (_: InterruptedException) {
                // остановлено штатно вместе с VPN — нормально
            } catch (e: Throwable) {
                Log.w(TAG, "Decoy loop stopped: ${e.message}")
            }
        }, "DecoyTraffic").apply { isDaemon = true; start() }
    }

    fun stop() {
        running = false
        thread?.interrupt()
        thread = null
    }

    private fun randomDelayMs(minMs: Long, maxMs: Long): Long =
        minMs + (random.nextDouble() * (maxMs - minMs)).toLong()

    private fun sendOne(vpnService: VpnService, urlString: String) {
        var rawSocket: Socket? = null
        var tlsSocket: Socket? = null
        try {
            val url = URL(urlString)
            val host = url.host
            val path = if (url.file.isNullOrEmpty()) "/" else url.file

            rawSocket = Socket()
            // Критично: protect() ДО connect(), иначе сокет уйдёт в TUN
            // и запрос зациклится сам на себя (тот же приём, что в
            // NetworkProfileDetector.detect()).
            if (!vpnService.protect(rawSocket)) {
                Log.d(TAG, "Decoy: protect() failed for $host — skipping")
                return
            }
            rawSocket.connect(InetSocketAddress(host, HTTPS_PORT), CONNECT_TIMEOUT_MS)
            rawSocket.soTimeout = READ_TIMEOUT_MS

            // Накладываем TLS поверх уже защищённого и подключённого
            // сокета — SSLSocketFactory.createSocket(existing, host, port,
            // autoClose) не создаёт НОВЫЙ TCP-сокет, а оборачивает уже
            // существующий, поэтому protect() выше действует и на этот
            // TLS-канал.
            //
            // v3.9.1: КРИТИЧЕСКИЙ фикс сборки — SSLSocketFactory.getDefault()
            // объявлен как `static SocketFactory getDefault()` (базовый
            // класс без createSocket(Socket, String, int, boolean) — этот
            // метод есть только в SSLSocketFactory). Без явного каста
            // Kotlin не компилирует вызов .createSocket(...) с этой
            // сигнатурой — падало на этапе "Build Debug APK" в CI.
            val sslFactory = SSLSocketFactory.getDefault() as SSLSocketFactory
            tlsSocket = sslFactory.createSocket(rawSocket, host, HTTPS_PORT, true)
            tlsSocket.soTimeout = READ_TIMEOUT_MS

            val out: OutputStream = tlsSocket.getOutputStream()
            val request = "GET $path HTTP/1.1\r\n" +
                    "Host: $host\r\n" +
                    "User-Agent: $DEFAULT_USER_AGENT\r\n" +
                    "Connection: close\r\n\r\n"
            out.write(request.toByteArray(Charsets.US_ASCII))
            out.flush()

            val reader = BufferedReader(InputStreamReader(tlsSocket.getInputStream(), Charsets.UTF_8))
            val statusLine = reader.readLine()
            Log.d(TAG, "Decoy request OK: $urlString -> $statusLine")
        } catch (e: Exception) {
            Log.d(TAG, "Decoy request failed (harmless): $urlString: ${e.message}")
        } finally {
            try { tlsSocket?.close() } catch (_: Exception) {}
            try { rawSocket?.close() } catch (_: Exception) {}
        }
    }
}
