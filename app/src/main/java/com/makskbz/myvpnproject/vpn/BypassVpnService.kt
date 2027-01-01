package com.makskbz.myvpnproject.vpn

import android.app.ActivityManager
import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.content.Context
import android.content.Intent
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.net.VpnService
import android.os.Build
import android.os.Debug
import android.os.ParcelFileDescriptor
import android.util.Log
import androidx.core.app.NotificationCompat
import java.io.FileInputStream
import java.io.FileOutputStream
import java.io.IOException
import java.nio.ByteBuffer
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors

class BypassVpnService : VpnService(), Runnable {

    companion object {
        const val TAG = "BypassVpnService"
        const val ACTION_START = "START"
        const val ACTION_STOP  = "STOP"
        const val EXTRA_ALLOWED_APPS = "ALLOWED_APPS"
        const val EXTRA_PRESET_ID   = "PRESET_ID"
        private const val NOTIFICATION_ID = 1337
        private const val CHANNEL_ID      = "vpn_channel"
    }

    private var vpnInterface: ParcelFileDescriptor? = null
    private var vpnThread: Thread? = null
    private var executorService: ExecutorService? = null
    private var monitorThread: Thread? = null
    private var networkCallback: ConnectivityManager.NetworkCallback? = null
    @Volatile private var activeNetworkKey: String = "unknown"
    @Volatile private var proxyEngineStopThread: Thread? = null
    @Volatile private var isRunning = false
    @Volatile private var activePresetId: String = "universal"
    @Volatile private var currentConfig: BypassConfig = ConfigManager.loadPreset("universal")
    @Volatile private var hasRealIpv6: Boolean = false

    // Статистика для авто-переключения
    @Volatile private var lastPacketTime = System.currentTimeMillis()
    @Volatile private var consecutiveFails = 0

    override fun onCreate() {
        super.onCreate()
        CrashLogger.checkpoint(this, "BypassVpnService.onCreate()")
        createNotificationChannel()
    }

    private fun buildEffectiveConfig(presetId: String): BypassConfig {
        val base = ConfigManager.loadPreset(presetId)
        val saved = ConfigManager.loadConfig(this)
        return base.copy(
            allowedApps           = saved.allowedApps,
            excludeBankingApps    = saved.excludeBankingApps,
            ephemeralSocksPort    = saved.ephemeralSocksPort,
            autoStartOnBoot       = saved.autoStartOnBoot,
            telegramBridgeEnabled = saved.telegramBridgeEnabled,
            telegramCfDomain      = saved.telegramCfDomain
        )
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        CrashLogger.checkpoint(this, "BypassVpnService.onStartCommand: action=${intent?.action}")
        when (intent?.action) {
            ACTION_START -> {
                val requested = intent.getStringExtra(EXTRA_PRESET_ID) ?: "universal"
                activeNetworkKey = NetworkStrategyCache.currentNetworkKey(this)
                val cachedForNet = if (requested == "universal") {
                    NetworkStrategyCache.getBestPreset(this, activeNetworkKey)
                } else null
                activePresetId = cachedForNet ?: requested
                currentConfig = buildEffectiveConfig(activePresetId)
                val allowedApps = intent.getStringArrayListExtra(EXTRA_ALLOWED_APPS)
                    ?: ArrayList(currentConfig.allowedApps)
                startVpn(allowedApps)
            }
            ACTION_STOP -> stopVpn()
        }
        return START_STICKY
    }

    private fun startVpn(allowedApps: ArrayList<String>?) {
        if (isRunning) return
        // v3.7.11 CIS-MAX: если предыдущая остановка (см. stopVpn()) ещё не
        // успела завершить ProxyEngine.stop() в своём асинхронном потоке —
        // ждём её (с таймаутом на случай, если тот поток сам где-то завис,
        // чтобы не заблокировать запуск VPN навсегда). Без этого быстрый
        // цикл "Остановить" -> "Запустить" рисковал бы столкнуться с
        // g_running=1 внутри ciadpiStart()/tun2socksStart() от предыдущего,
        // ещё не остановленного движка.
        proxyEngineStopThread?.let { t ->
            if (t.isAlive) {
                CrashLogger.checkpoint(this, "startVpn: ждём завершения предыдущего ProxyEngine.stop()")
                try { t.join(3000) } catch (_: InterruptedException) {}
                if (t.isAlive) {
                    CrashLogger.checkpoint(this, "startVpn: предыдущий ProxyEngine.stop() всё ещё не завершился после 3с — продолжаем всё равно")
                }
            }
        }
        proxyEngineStopThread = null
        isRunning = true
        VpnStateStore.setRunning(true)
        VpnTileService.requestTileUpdate(this)
        CrashLogger.checkpoint(this, "startVpn: перед startForeground()")
        try {
            startForeground(NOTIFICATION_ID, buildNotification())
            CrashLogger.checkpoint(this, "startVpn: startForeground() успешно выполнен")
        } catch (e: Throwable) {
            CrashLogger.checkpoint(this, "startVpn: startForeground() выбросил ${e.javaClass.name}: ${e.message}")
            throw e
        }
        executorService = Executors.newCachedThreadPool()
        vpnThread = Thread({ runVpn(allowedApps) }, "BypassVpnThread").apply { start() }
        startFastMemoryWatch()
        Log.i(TAG, "VPN service v4.0 started. Preset: $activePresetId")
    }

    // v3.7.7 CIS-MAX: предыдущий checkpoint-лог показал, что процесс
    // умирает МЕНЕЕ ЧЕМ ЗА СЕКУНДУ после входа в runNativeIdleLoop() —
    // раньше, чем успевают сработать чекпоинты tick=1 (через ~1000ms) и
    // AsnAutoDetect: вызываем detect() (через ~1500ms). Это исключает ASN
    // auto-detect как причину и указывает на сам нативный tun2socks/ciadpi
    // под ПЕРВОЙ ВОЛНОЙ реального трафика устройства (addRoute("0.0.0.0",0)
    // + addRoute("::",0) означают, что ВЕСЬ трафик телефона — десятки
    // фоновых приложений и системных сервисов одновременно — мгновенно
    // пошёл через TUN, в отличие от синтетического E2E-теста с одним
    // TCP-соединением). Наиболее вероятная причина такого профиля —
    // Android Low Memory Killer (cgroup OOM), который тоже посылает
    // SIGKILL напрямую, БЕЗ гарантированного вызова onLowMemory()/
    // onTrimMemory() ДО самого убийства (это лишь заблаговременные
    // предупреждения, не гарантия). Быстрый (250мс) независимый поток
    // логирует реальное потребление памяти, чтобы подтвердить/опровергнуть
    // эту гипотезу за то же самое окно жизни процесса.
    private fun startFastMemoryWatch() {
        Thread({
            try {
                val am = getSystemService(Context.ACTIVITY_SERVICE) as? ActivityManager
                var tick = 0
                while (isRunning) {
                    tick++
                    val nativeHeap = Debug.getNativeHeapAllocatedSize() / 1024
                    val runtime = Runtime.getRuntime()
                    val jvmUsedKb = (runtime.totalMemory() - runtime.freeMemory()) / 1024
                    val memInfo = ActivityManager.MemoryInfo()
                    am?.getMemoryInfo(memInfo)
                    // v3.7.7: количество открытых файловых дескрипторов процесса —
                    // SocksUdpClient/BSocksClient открывают новый сокет НА КАЖДОЕ
                    // соединение; при реальной нагрузке (десятки одновременных
                    // системных сервисов/приложений через TUN) возможно
                    // исчерпание лимита fd (RLIMIT_NOFILE), что тоже приводит к
                    // abort()/SIGSEGV в нативном коде при попытке открыть ещё один.
                    val fdCount = try {
                        java.io.File("/proc/self/fd").list()?.size ?: -1
                    } catch (_: Exception) { -1 }
                    CrashLogger.checkpoint(
                        this,
                        "mem-watch #$tick: nativeHeapKb=$nativeHeap jvmUsedKb=$jvmUsedKb " +
                                "systemAvailKb=${memInfo.availMem / 1024} systemLowMemory=${memInfo.lowMemory} " +
                                "systemThresholdKb=${memInfo.threshold / 1024} openFds=$fdCount"
                    )
                    Thread.sleep(250)
                }
            } catch (_: InterruptedException) {
                // сервис остановлен — нормально
            } catch (e: Throwable) {
                CrashLogger.checkpoint(this, "mem-watch: FATAL ${e.javaClass.name}: ${e.message}")
            }
        }, "FastMemoryWatch").apply { isDaemon = true; start() }
    }

    // v3.7.11 CIS-MAX: КРИТИЧЕСКИЙ фикс — пользователь сообщил, что нажатие
    // "ОСТАНОВИТЬ VPN" в UI не убирает системный значок VPN-ключа в статус-
    // баре Android — приходится вручную отключать через системное
    // всплывающее уведомление "VPN подключён".
    //
    // Причина: старый порядок был (1) ProxyEngine.stop() (2)
    // vpnInterface?.close(). ProxyEngine.stop() делает pthread_join() на
    // ДВУХ нативных потоках (tun2socks_thread, ciadpi_thread) и блокирует
    // вызывающий поток, пока они не завершатся сами. Android же считает
    // VPN активным до тех пор, пока не закрыт файловый дескриптор
    // vpnInterface (см. VpnService.Builder.establish() — системный
    // VPN-индикатор привязан именно к этому fd, а не к жизни процесса
    // приложения) — то есть значок ключа висит ровно до строки (2), а она
    // выполняется только ПОСЛЕ того, как оба потока успеют дойти до
    // pthread_join(). В byedpi resolve() использует блокирующий
    // getaddrinfo() без таймаута прямо в однопоточном event loop
    // ciadpi_thread — если в момент нажатия "Остановить" шёл DNS-резолв,
    // поток застревает там на неопределённое время (getaddrinfo() не
    // прерывается сигналом остановки shutdown(server_fd) и не имеет
    // настраиваемого таймаута), и pthread_join() в главном потоке ждёт
    // этого сколько угодно — vpnInterface.close() никогда не
    // выполняется, и системный VPN-индикатор не гаснет.
    //
    // Исправление: закрываем vpnInterface ПЕРВЫМ ДЕЛОМ (немедленно
    // освобождает VPN на уровне системы — Android сразу гасит значок и
    // восстанавливает обычную маршрутизацию, что решает видимый
    // пользователю симптом), а остановку native-движка (ProxyEngine.stop())
    // переносим в отдельный поток — она больше не блокирует ни главный
    // поток, ни возврат из stopVpn()/onStartCommand(), и не может вызвать
    // ANR, даже если native-потоки зависнут на getaddrinfo() на долгое
    // время.
    //
    // v3.7.12 CIS-MAX ПОДТВЕРЖДЕНО: временная диагностика через
    // ConnectivityManager.getNetworkCapabilities() (сразу после close() и
    // через 2с) показала на реальном устройстве activeNetwork is VPN:
    // false в ОБОИХ замерах — то есть система Android перестаёт считать
    // VPN активным менее чем за ~15мс после нажатия "Остановить VPN".
    // Значит фикс выше работает корректно, реального бага с "зависшим"
    // VPN-туннелем нет. Системный экран с длительностью сессии/счётчиками
    // трафика и кнопкой "Отключиться", который пользователь видит после
    // остановки — это отдельный СТАНДАРТНЫЙ системный UI Android
    // (обычно открывается долгим нажатием на значок VPN-ключа в шторке
    // уведомлений, либо "Настройки -> Сеть -> VPN") — он показывает
    // снимок состояния на момент открытия и требует ручного
    // подтверждения независимо от того, остановлен ли VPN программно —
    // это штатное поведение самой ОС (в частности ColorOS), не связанное
    // с нашим кодом. Диагностический код (ConnectivityManager-проверки)
    // удалён после подтверждения — см. TUN2SOCKS_AND_ECH_PLAN.md,
    // раздел 13.6.
    private fun stopVpn() {
        if (!isRunning) return
        isRunning = false
        VpnStateStore.setRunning(false)
        VpnTileService.requestTileUpdate(this)
        CrashLogger.checkpoint(this, "stopVpn: начало")
        monitorThread?.interrupt()
        monitorThread = null
        unregisterNetworkMonitor()
        try { TelegramWsBridge.attachVpnService(null) } catch (_: Exception) {}
        try { DecoySniProber.stop() } catch (_: Exception) {}
        try { DecoyTrafficGenerator.stop() } catch (_: Exception) {}

        // Шаг 1 (КРИТИЧНО первым): закрываем TUN fd — Android немедленно
        // считает VPN отключённым и гасит системный значок/уведомление,
        // независимо от того, как долго ещё будет останавливаться
        // нативный движок ниже.
        try {
            vpnInterface?.close()
            CrashLogger.checkpoint(this, "stopVpn: vpnInterface.close() выполнен")
        } catch (e: Exception) {
            Log.e(TAG, "Close error", e)
            CrashLogger.checkpoint(this, "stopVpn: vpnInterface.close() выбросил ${e.javaClass.name}")
        }
        vpnInterface = null

        vpnThread?.interrupt()
        vpnThread = null
        executorService?.shutdownNow()
        executorService = null

        // Шаг 2: останавливаем нативный движок (tun2socks/ciadpi) АСИНХРОННО
        // в отдельном daemon-потоке — pthread_join() внутри может занять
        // время (например, если ciadpi_thread завис в блокирующем
        // getaddrinfo() без таймаута), но это больше не влияет на видимое
        // пользователю состояние VPN (уже отключён на шаге 1) и не рискует
        // задержать onStartCommand()/вызвать ANR.
        proxyEngineStopThread = Thread({
            try {
                CrashLogger.checkpoint(this, "stopVpn: (async) перед ProxyEngine.stop()")
                ProxyEngine.stop()
                CrashLogger.checkpoint(this, "stopVpn: (async) ProxyEngine.stop() вернулся")
            } catch (e: Exception) {
                Log.w(TAG, "ProxyEngine stop error", e)
                CrashLogger.checkpoint(this, "stopVpn: (async) ProxyEngine.stop() выбросил ${e.javaClass.name}")
            }
        }, "ProxyEngineStop").apply { isDaemon = true; start() }

        stopForeground(true)
        stopSelf()
        CrashLogger.checkpoint(this, "stopVpn: finished (foreground/self остановлены)")
        Log.i(TAG, "VPN stopped")
    }

    private fun registerNetworkMonitor() {
        unregisterNetworkMonitor()
        try {
            val cm = getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager ?: return
            val req = NetworkRequest.Builder()
                .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
                .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
                .build()
            val cb = object : ConnectivityManager.NetworkCallback() {
                override fun onAvailable(network: Network) {
                    if (!isRunning) return
                    val newKey = NetworkStrategyCache.currentNetworkKey(this@BypassVpnService)
                    if (newKey != "unknown" && newKey != activeNetworkKey) {
                        Log.i(TAG, "Network switched: $activeNetworkKey -> $newKey")
                        activeNetworkKey = newKey
                        DohResolver.closeAllIdle()
                        TelegramWsBridge.flushStateOnNetworkChange()
                        val cached = NetworkStrategyCache.getBestPreset(this@BypassVpnService, newKey)
                        if (cached != null && cached != activePresetId) {
                            executorService?.submit { applyPresetRestart(cached, "Сеть $newKey → $cached") }
                        }
                    }
                }
            }
            cm.registerNetworkCallback(req, cb)
            networkCallback = cb
        } catch (e: Exception) {
            Log.w(TAG, "registerNetworkMonitor failed: ${e.message}")
        }
    }

    private fun unregisterNetworkMonitor() {
        val cb = networkCallback ?: return
        networkCallback = null
        try {
            val cm = getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager
            cm?.unregisterNetworkCallback(cb)
        } catch (_: Exception) {}
    }

    override fun run() {}

    private fun runVpn(allowedApps: ArrayList<String>?) {
        try {
            CrashLogger.checkpoint(this, "runVpn: начало, allowedApps=${allowedApps?.size ?: 0}")

            hasRealIpv6 = try {
                Ipv6Connectivity.hasRealIpv6()
            } catch (e: Exception) {
                Log.w(TAG, "IPv6 connectivity check failed: ${e.message}")
                false
            }
            CrashLogger.checkpoint(this, "runVpn: hasRealIpv6=$hasRealIpv6")

            // v4.5 CIS-MAX: ECS-first DNS order so GeoDNS returns local RU/CIS
            // CDN edge IPs instead of European PoPs that hit 16 KB TSPU freezes.
            val builder = Builder()
                .setSession("VPN_KBZMAX")
                .addAddress("10.0.0.2", 24)
                .addRoute("0.0.0.0", 0)
                .addDnsServer("8.8.8.8")     // Google (ECS)
                .addDnsServer("8.8.4.4")     // Google (ECS)
                .addDnsServer("9.9.9.11")    // Quad9 (ECS)
                .addDnsServer("94.140.14.14") // AdGuard
                .addDnsServer("1.1.1.1")     // Cloudflare fallback
                .setMtu(1400)
                .setBlocking(true)

            if (hasRealIpv6) {
                builder.addAddress("fd00:1:fd00:1:fd00:1:fd00:1", 64)
                builder.addRoute("::", 0)
            }

            currentConfig = buildEffectiveConfig(activePresetId)

            if (!allowedApps.isNullOrEmpty()) {
                val filteredApps = allowedApps.filter { it != packageName }
                Log.i(TAG, "Split tunneling for: $filteredApps")
                for (pkg in filteredApps) {
                    try { builder.addAllowedApplication(pkg) }
                    catch (e: Exception) { Log.w(TAG, "Skipping package: $pkg", e) }
                }
            } else {
                // Disallowed mode: exclude Google Play Services + RU/KZ banking &
                // gov apps by default (210-ФЗ March 2027 antifraud protection) + self.
                val bypass = BankExclusionList.defaultDisallowedPackages(currentConfig.excludeBankingApps)
                for (bp in bypass) { try { builder.addDisallowedApplication(bp) } catch (_: Exception) {} }
                try { builder.addDisallowedApplication(packageName) } catch (_: Exception) {}
            }

            CrashLogger.checkpoint(this, "runVpn: перед builder.establish()")
            vpnInterface = builder.establish()
            CrashLogger.checkpoint(this, "runVpn: builder.establish() вернул ${if (vpnInterface != null) "успех" else "null"}")
            if (vpnInterface == null) {
                Log.e(TAG, "Failed to establish VPN interface")
                isRunning = false
                return
            }

            val tunFd = vpnInterface!!.fd
            CrashLogger.checkpoint(this, "runVpn: tunFd=$tunFd, перед ProxyEngine.start()")

            val nativeOk = try {
                ProxyEngine.start(tunFd, currentConfig, this, hasRealIpv6)
            } catch (e: Exception) {
                Log.e(TAG, "ProxyEngine start failed", e)
                CrashLogger.checkpoint(this, "runVpn: ProxyEngine.start() выбросил ${e.javaClass.name}: ${e.message}")
                false
            }
            CrashLogger.checkpoint(this, "runVpn: ProxyEngine.start() вернул $nativeOk")
            val nativeTun2socksBuilt = try {
                nativeOk && ProxyEngine.isNativeTun2socksBuilt()
            } catch (e: Exception) {
                Log.w(TAG, "isNativeTun2socksBuilt check failed: ${e.message}")
                false
            }
            CrashLogger.checkpoint(this, "runVpn: nativeTun2socksBuilt=$nativeTun2socksBuilt")
            Log.i(TAG, "Native engine started=$nativeOk nativeTun2socks=$nativeTun2socksBuilt " +
                    "preset=$activePresetId fd=$tunFd port=${ProxyEngine.activeSocksPort}")

            VpnStateStore.setActivePreset(activePresetId)
            TelegramWsBridge.attachVpnService(this)
            if (currentConfig.telegramBridgeEnabled) {
                try {
                    TelegramWsBridge.start(this, this, currentConfig.telegramCfDomain)
                } catch (e: Exception) {
                    Log.w(TAG, "TelegramWsBridge start failed: ${e.message}")
                }
            }

            registerNetworkMonitor()
            startPresetMonitor(nativeTun2socksBuilt)
            startAsnAutoDetect()
            if (currentConfig.decoyEnabled) {
                try {
                    DecoySniProber.start(this)
                } catch (e: Exception) {
                    Log.w(TAG, "DecoySniProber failed to start: ${e.message}")
                }
            }
            try {
                DecoyTrafficGenerator.start(this)
            } catch (e: Exception) {
                Log.w(TAG, "DecoyTrafficGenerator failed to start: ${e.message}")
            }

            if (nativeTun2socksBuilt) {
                Log.i(TAG, "Native tun2socks active — Kotlin packet-loop disabled, TUN owned by native code")
                CrashLogger.checkpoint(this, "runVpn: перед runNativeIdleLoop()")
                runNativeIdleLoop()
            } else {
                Log.w(TAG, "Native tun2socks NOT built — falling back to limited Kotlin packet-loop")
                CrashLogger.checkpoint(this, "runVpn: перед runKotlinPacketLoop()")
                runKotlinPacketLoop()
            }

        } catch (e: InterruptedException) {
            Log.i(TAG, "VPN thread interrupted")
            CrashLogger.checkpoint(this, "runVpn: InterruptedException пойман")
        } catch (e: IOException) {
            Log.e(TAG, "VPN IO exception", e)
            CrashLogger.checkpoint(this, "runVpn: IOException пойман: ${e.message}")
        } catch (e: Throwable) {
            Log.e(TAG, "VPN fatal", e)
            CrashLogger.checkpoint(this, "runVpn: FATAL Throwable ${e.javaClass.name}: ${e.message}")
        } finally {
            CrashLogger.checkpoint(this, "runVpn: finally, вызываем stopVpn()")
            stopVpn()
        }
    }

    private fun runNativeIdleLoop() {
        CrashLogger.checkpoint(this, "runNativeIdleLoop: вход, isRunning=$isRunning")
        var lastStatsTime = System.currentTimeMillis()
        var lastBytesIn = 0L
        var lastBytesOut = 0L
        var tick = 0
        while (isRunning) {
            try {
                Thread.sleep(1000)
            } catch (_: InterruptedException) {
                break
            }
            tick++
            if (tick <= 10 || tick % 10 == 0) {
                CrashLogger.checkpoint(this, "runNativeIdleLoop: tick=$tick (${tick}s после входа)")
            }
            val now = System.currentTimeMillis()
            val dtSec = (now - lastStatsTime) / 1000.0
            if (dtSec >= 3.0) {
                val stats = ProxyEngine.getNativeStats()
                if (stats != null) {
                    val speedIn = ((stats.bytesIn - lastBytesIn).coerceAtLeast(0L)) / dtSec
                    val speedOut = ((stats.bytesOut - lastBytesOut).coerceAtLeast(0L)) / dtSec
                    lastBytesIn = stats.bytesIn
                    lastBytesOut = stats.bytesOut
                    VpnStateStore.update(
                        VpnRuntimeState(
                            isRunning = true,
                            speedInBytesPerSec = speedIn,
                            speedOutBytesPerSec = speedOut,
                            stats = stats
                        )
                    )
                    if (tick % 6 == 0) {
                        val down = VpnStateStore.formatSpeed(speedIn)
                        val up = VpnStateStore.formatSpeed(speedOut)
                        updateNotification("↓ $down • ↑ $up • соед.: ${stats.activeConns}")
                    }
                }
                lastStatsTime = now
            }
        }
        Log.i(TAG, "Native idle loop finished")
    }

    /**
     * Fallback-путь для stub-сборки (badvpn недоступен). Использует
     * старую Kotlin-фрагментацию TLS ClientHello без полноценного TCP/IP
     * стека — заведомо ограниченный режим, см. класс-level комментарий
     * runVpn() и TUN2SOCKS_AND_ECH_PLAN.md.
     */
    private fun runKotlinPacketLoop() {
        val input = FileInputStream(vpnInterface!!.fileDescriptor)
        val output = FileOutputStream(vpnInterface!!.fileDescriptor)
        val buffer = ByteBuffer.allocate(32767)

        Log.i(TAG, "Starting Kotlin PacketProcessor loop (fallback, stub build) — CIS optimized")
        var packetsProcessed = 0L
        var lastStatTime = System.currentTimeMillis()

        while (isRunning) {
            val length = try {
                input.read(buffer.array())
            } catch (e: IOException) {
                if (isRunning) Log.e(TAG, "TUN read error", e)
                break
            }

            if (length > 0) {
                lastPacketTime = System.currentTimeMillis()
                val packetCopy = buffer.array().copyOf(length)
                val cfgSnapshot = currentConfig
                executorService?.submit {
                    try {
                        synchronized(output) {
                            PacketProcessor.processPacket(packetCopy, length, output, cfgSnapshot)
                        }
                        packetsProcessed++
                    } catch (e: Exception) {
                        Log.e(TAG, "Error in packet loop", e)
                    }
                }
                buffer.clear()

                val now = System.currentTimeMillis()
                if (now - lastStatTime > 10000) {
                    val stats = try { PacketProcessor::class.java.getMethod("getStats").invoke(PacketProcessor) } catch (_: Exception) { "" }
                    Log.i(TAG, "Stats: $packetsProcessed pkts $stats preset=$activePresetId")
                    updateNotification("Пакетов: $packetsProcessed • $activePresetId")
                    lastStatTime = now
                }
            }
        }

        Log.i(TAG, "Kotlin loop finished, packets=$packetsProcessed")
    }

    // ===== ASN auto-detect — v3.6 CIS-MAX =====
    // Один раз при старте VPN пытаемся определить оператора (Казахтелеком/
    // Kcell/МТС/Билайн/Ростелеком) по ASN и, если пользователь ещё не
    // выбрал специфичный CIS-пресет вручную, сразу переключаемся на
    // тюнингованный под этого оператора пресет — не дожидаясь провала
    // connectivity-теста в startPresetMonitor().
    private fun startAsnAutoDetect() {
        Thread({
            try {
                CrashLogger.checkpoint(this, "startAsnAutoDetect: поток запущен, ждём 1500ms")
                Thread.sleep(1500)
                if (!isRunning) return@Thread
                val profile = NetworkProfileDetector.detect(this)
                val suggested = NetworkProfileDetector.presetForIsp(profile)
                CrashLogger.checkpoint(this, "startAsnAutoDetect: suggested=$suggested activePresetId=$activePresetId")
                if (suggested != null && suggested != activePresetId &&
                    activePresetId == "universal" && isRunning) {
                    Log.i(TAG, "ASN auto-detect: switching to CIS-tuned preset $suggested " +
                            "(isp=${profile?.isp}, as=${profile?.asn})")
                    applyPresetRestart(suggested, "Авто-определение оператора → $suggested")
                    NetworkStrategyCache.saveBestPreset(this, suggested, activeNetworkKey)
                }
            } catch (_: InterruptedException) {
            } catch (e: Throwable) {
                Log.w(TAG, "ASN auto-detect failed: ${e.message}")
            }
        }, "AsnAutoDetect").apply { isDaemon = true; start() }
    }

    private fun startPresetMonitor(nativeBuilt: Boolean) {
        monitorThread?.interrupt()
        monitorThread = Thread({
            var idx = 0
            var lastSeenBytesIn = 0L
            while (isRunning) {
                try {
                    Thread.sleep(15000)
                    if (!isRunning) break
                    var needTest = (++idx % 4 == 0)
                    if (!nativeBuilt) {
                        val idleMs = System.currentTimeMillis() - lastPacketTime
                        if (idleMs > 30000) needTest = true
                    }
                    if (needTest) {
                        val currentBytesIn = if (nativeBuilt) {
                            ProxyEngine.getNativeStats()?.bytesIn ?: 0L
                        } else 0L
                        val trafficFlowing = nativeBuilt && currentBytesIn > lastSeenBytesIn + 24_576L
                        lastSeenBytesIn = currentBytesIn

                        if (trafficFlowing) {
                            consecutiveFails = 0
                            NetworkStrategyCache.saveBestPreset(this, activePresetId, activeNetworkKey)
                            continue
                        }

                        // v4.5: Honest >24 KB payload probe explicitly routed through
                        // active local SOCKS5 ciadpi (catches 16 KB behavioral freezes
                        // that tiny generate_204 checks miss).
                        val ok = StrategyAutoTuner.verifyActiveProxyHealth(ProxyEngine.activeSocksPort)
                        if (ok) {
                            consecutiveFails = 0
                            NetworkStrategyCache.saveBestPreset(this, activePresetId, activeNetworkKey)
                        } else {
                            consecutiveFails++
                            Log.w(TAG, "SOCKS5 >24KB health probe failed $consecutiveFails/3")
                            if (consecutiveFails >= 3) {
                                switchToNextPreset()
                                consecutiveFails = 0
                            }
                        }
                    } else {
                        consecutiveFails = 0
                    }
                } catch (_: InterruptedException) {
                    break
                } catch (e: Exception) {
                    Log.e(TAG, "Monitor error", e)
                }
            }
        }, "PresetMonitor").apply { isDaemon = true; start() }
    }

    private fun switchToNextPreset() {
        val presets = AUTO_SWITCH_ORDER
        val currentIdx = presets.indexOf(activePresetId).let { if (it >= 0) it else 0 }
        val nextId = presets[(currentIdx + 1) % presets.size]
        Log.w(TAG, "Auto-switch preset: $activePresetId → $nextId")
        applyPresetRestart(nextId, "Авто-переключение → $nextId")
    }

    @Synchronized
    private fun applyPresetRestart(presetId: String, notifText: String) {
        if (!isRunning) return
        try {
            activePresetId = presetId
            currentConfig = buildEffectiveConfig(presetId)
            VpnStateStore.setActivePreset(presetId)
            ProxyEngine.stop()
            val tunFd = vpnInterface?.fd ?: -1
            if (tunFd > 0 && isRunning) {
                Thread.sleep(300)
                ProxyEngine.start(tunFd, currentConfig, this, hasRealIpv6)
            }
            updateNotification(notifText)
        } catch (e: Throwable) {
            Log.e(TAG, "applyPresetRestart($presetId) failed", e)
        }
    }

    private fun updateNotification(text: String) {
        try {
            val nm = getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
            val n = NotificationCompat.Builder(this, CHANNEL_ID)
                .setContentTitle("VPN_KBZMAX активен")
                .setContentText(text)
                .setSmallIcon(android.R.drawable.ic_lock_lock)
                .setOngoing(true)
                .build()
            nm.notify(NOTIFICATION_ID, n)
        } catch (_: Exception) {}
    }

    override fun onDestroy() {
        CrashLogger.checkpoint(this, "BypassVpnService.onDestroy() — сервис уничтожается системой или самим приложением")
        stopVpn()
        super.onDestroy()
    }

    // v3.7.5 CIS-MAX: onTaskRemoved() вызывается, когда пользователь свайпает
    // приложение из списка недавних — на некоторых агрессивных прошивках
    // (ColorOS/MIUI) система может это интерпретировать как "приложение
    // закрыто" и убить процесс целиком вместе с сервисом, даже если сервис
    // формально foreground. Чекпоинт поможет отличить этот сценарий от
    // краша при простом нажатии кнопки (когда приложение остаётся открытым).
    override fun onTaskRemoved(rootIntent: Intent?) {
        CrashLogger.checkpoint(this, "BypassVpnService.onTaskRemoved() — приложение убрано из недавних задач")
        super.onTaskRemoved(rootIntent)
    }

    override fun onLowMemory() {
        CrashLogger.checkpoint(this, "BypassVpnService.onLowMemory() — система сигнализирует о нехватке памяти")
        super.onLowMemory()
    }

    override fun onTrimMemory(level: Int) {
        CrashLogger.checkpoint(this, "BypassVpnService.onTrimMemory(level=$level)")
        super.onTrimMemory(level)
    }

    // ── Foreground helpers ────────────────────────────────────────────
    private fun createNotificationChannel() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val ch = NotificationChannel(
                CHANNEL_ID, "VPN сервис",
                NotificationManager.IMPORTANCE_LOW
            ).apply { description = "VPN_KBZMAX DPI bypass CIS" }
            (getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager)
                .createNotificationChannel(ch)
        }
    }

    private fun buildNotification(): Notification =
        NotificationCompat.Builder(this, CHANNEL_ID)
            .setContentTitle("VPN_KBZMAX активен")
            .setContentText("DPI bypass • $activePresetId • RU/CIS")
            .setSmallIcon(android.R.drawable.ic_lock_lock)
            .setOngoing(true)
            .build()
}
