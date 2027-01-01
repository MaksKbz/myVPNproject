package com.makskbz.myvpnproject.vpn

import android.content.Context
import org.json.JSONObject

// ==============================================================================
// Модели данных
// ==============================================================================

/**
 * Основная конфигурация приложения.
 * Сериализуется в JSON и хранится в SharedPreferences.
 * Использует только стандартный Android API (без Gson и androidx.preference).
 */
data class BypassConfig(
    val presetName: String = "universal",
    val socksPort: Int = 1080,
    val splitPosition: String? = null,
    val disorderPosition: String? = null,
    val oobPosition: String? = null,
    val fakeEnabled: Boolean = false,
    val fakeTtl: Int = 8,
    val dropSack: Boolean = false,
    val tlsRec: String? = null,
    val modHttp: String? = null,
    val autoMode: String? = null,
    val udpFakeCount: Int? = null,
    val allowedApps: List<String> = emptyList(),
    // v3.6/v4.0: перехватывать UDP:53 на уровне tun2socks и резолвить через RFC 8484 DoH
    val dnsInterceptEnabled: Boolean = true,
    // v4.0: same-source-port TCP decoy против ~16 КБ заморозки ТСПУ (Cloudflare/Hetzner/DO/OVH)
    val decoyEnabled: Boolean = true,
    // v4.0: DeadHosts circuit-breaker для зависших видеосерверов YouTube (*.googlevideo.com)
    val deadHostsEnabled: Boolean = true,
    // v4.0: избирательный обход (незаблокированные сайты напрямую + пассивный авто-блэклист)
    val selectiveBypassEnabled: Boolean = true,
    // v4.5: исключать банки и госсервисы РФ/КЗ по умолчанию (защита от антифрода 210-ФЗ)
    val excludeBankingApps: Boolean = true,
    // v4.5: случайный локальный порт SOCKS5 вместо фиксированного 1080 (защита от сканеров)
    val ephemeralSocksPort: Boolean = true,
    // v4.5: автозапуск при загрузке устройства (по умолчанию выключен)
    val autoStartOnBoot: Boolean = false,
    // v4.5: встроенный локальный Telegram-ускоритель (MTProto -> WebSocket)
    val telegramBridgeEnabled: Boolean = false,
    // v4.5: опциональный домен Cloudflare Flexible SSL для резерва Telegram-моста
    val telegramCfDomain: String = ""
)

/**
 * Пресет — именованный набор CLI-аргументов для ciadpi.
 */
data class Preset(
    val id: String,
    val name: String,
    val description: String,
    val config: BypassConfig
)

// ==============================================================================
// Пресеты (из гайда B4/ByeDPI)
// ==============================================================================

val PRESETS: List<Preset> = listOf(
    Preset(
        id = "universal",
        name = "Универсальный",
        description = "Рекомендуется по умолчанию. Disorder по SNI + OOB + Fake TTL — против ТСПУ/Cloudflare (meduza, youtube).",
        config = BypassConfig(
            presetName = "universal",
            // v3.7.14: усиленный дефолт. Раньше только disorder@1 без SNI-флага
            // и без fake — этого часто не хватало против ТСПУ на Cloudflare
            // (meduza.io и т.п.). Теперь: split/disorder по SNI + OOB + decoy
            // fake-пакет с низким TTL, чтобы DPI увидел «чистый» ClientHello.
            splitPosition = "1+s",
            disorderPosition = "1",
            oobPosition = "1+s",
            fakeEnabled = true,
            fakeTtl = 6,
            dropSack = true,
            tlsRec = "1+s",
            udpFakeCount = 1,
            autoMode = "n"
        )
    ),
    Preset(
        id = "youtube",
        name = "YouTube (агрессивный)",
        description = "Split + Disorder + Drop SACK + OOB + TLS Record split + Fake.",
        config = BypassConfig(
            presetName = "youtube",
            splitPosition = "1",
            disorderPosition = "1",
            oobPosition = "1+s",
            fakeEnabled = true,
            fakeTtl = 8,
            dropSack = true,
            tlsRec = "1+s",
            autoMode = "r,t,s"
        )
    ),
    Preset(
        id = "telegram",
        name = "Telegram",
        description = "Split + Disorder + Fake + HTTP modification.",
        config = BypassConfig(
            presetName = "telegram",
            splitPosition = "1",
            disorderPosition = "1",
            fakeEnabled = true,
            fakeTtl = 8,
            modHttp = "h,d,r",
            autoMode = "t,r,s"
        )
    ),
    Preset(
        id = "minimal",
        name = "Минимальный (экономия батареи)",
        description = "Split + OOB. Минимальное потребление CPU и батареи.",
        config = BypassConfig(
            presetName = "minimal",
            splitPosition = "1",
            oobPosition = "1"
        )
    ),
    // ==========================================================================
    // v3.8 CIS-MAX — WhatsApp заблокирован в РФ (12 февраля 2026, TSPU/DPI
    // Роскомнадзора) тем же техническим механизмом, что и Telegram/YouTube:
    // TSPU распознаёт TLS ClientHello по SNI (whatsapp.net/whatsapp.com/
    // Meta CDN edge-домены) и либо роняет TCP-соединение (RST/corruption),
    // либо портит TLS handshake на лету. WhatsApp Voice/Video используют
    // собственный UDP/STUN-подобный протокол (не QUIC) — TCP-фрагментация
    // ClientHello (split/disorder/oob) достаточна для текстовых чатов и
    // медиа через TCP-fallback; для голосовых/видео звонков специального
    // обхода на уровне этого движка нет (см. справку в UI — ограничение
    // задокументировано явно, чтобы не создавать ложных ожиданий).
    // ==========================================================================
    Preset(
        id = "whatsapp-ru",
        name = "WhatsApp (РФ)",
        description = "Split по SNI + OOB + Disorder + Fake TTL + TLS record split — против TSPU-блокировки WhatsApp в России (с 12.02.2026).",
        config = BypassConfig(
            presetName = "whatsapp-ru",
            splitPosition = "1+s",
            disorderPosition = "1",
            oobPosition = "2+s",
            fakeEnabled = true,
            fakeTtl = 7,
            dropSack = true,
            tlsRec = "1+s",
            autoMode = "n,r"
        )
    ),
    Preset(
        id = "aggressive",
        name = "Максимальный (агрессивный)",
        description = "Все методы одновременно. Для упрямых блокировок.",
        config = BypassConfig(
            presetName = "aggressive",
            splitPosition = "1+s",
            disorderPosition = "1+s",
            fakeEnabled = true,
            fakeTtl = 8,
            dropSack = true,
            modHttp = "h,d,r",
            tlsRec = "1+s"
        )
    ),

    // ==========================================================================
    // v3.6 CIS-MAX — пресеты, тюнингованные под конкретных операторов СНГ.
    // TTL для fake-пакетов подобран так, чтобы пакет "умирал" примерно на
    // границе между клиентом и DPI-коробкой оператора, но не долетал до
    // реального сервера назначения — тогда DPI видит валидный (поддельный)
    // ClientHello, а настоящий сервер его никогда не получает.
    // Значения TTL — эмпирические ориентиры по типичной топологии сети
    // оператора (число хопов до пограничного DPI), могут потребовать
    // ручной подстройки под конкретный регион/сегмент сети.
    // ==========================================================================
    Preset(
        id = "kz-telecom",
        name = "Казахтелеком / Kcell (KZ)",
        description = "Тюнинг под ТСПУ-подобные DPI казахстанских операторов: OOB + fake TTL=4 + disorder.",
        config = BypassConfig(
            presetName = "kz-telecom",
            oobPosition = "2",
            disorderPosition = "1",
            fakeEnabled = true,
            fakeTtl = 4,
            dropSack = true,
            autoMode = "n,r"
        )
    ),
    Preset(
        id = "mts-ru",
        name = "МТС (РФ)",
        description = "Split + fake TTL=5 + TLS record split — под DPI МТС.",
        config = BypassConfig(
            presetName = "mts-ru",
            splitPosition = "2",
            disorderPosition = "1",
            fakeEnabled = true,
            fakeTtl = 5,
            dropSack = true,
            tlsRec = "1",
            autoMode = "r,s"
        )
    ),
    Preset(
        id = "beeline-ru",
        name = "Билайн (РФ)",
        description = "OOB по SNI + fake TTL=6 + HTTP-модификация — под DPI Билайна.",
        config = BypassConfig(
            presetName = "beeline-ru",
            oobPosition = "1+s",
            fakeEnabled = true,
            fakeTtl = 6,
            modHttp = "h,d",
            autoMode = "n,t"
        )
    ),
    Preset(
        id = "rostelecom",
        name = "Ростелеком (РФ)",
        description = "Агрессивный набор под ТСПУ Ростелекома: split+disorder+fake TTL=3+drop SACK.",
        config = BypassConfig(
            presetName = "rostelecom",
            splitPosition = "1+s",
            disorderPosition = "1+s",
            fakeEnabled = true,
            fakeTtl = 3,
            dropSack = true,
            tlsRec = "1+s",
            modHttp = "h,d,r",
            autoMode = "r,t,s"
        )
    )
)

/**
 * v3.8 CIS-MAX: порядок ПОЛНОСТЬЮ АВТОМАТИЧЕСКОГО перебора пресетов —
 * пользователь больше не выбирает метод обхода вручную (обычные люди не
 * разбираются в терминах split/disorder/OOB/fake TTL), приложение само
 * пробует пресеты по возрастанию "агрессивности" (потребление CPU/
 * батареи и инвазивность модификации трафика), начиная с максимально
 * лёгкого универсального метода и заканчивая максимально агрессивным
 * (aggressive — комбинация всех техник одновременно) как последним
 * резервным вариантом. См. BypassVpnService.startPresetMonitor()/
 * switchToNextPreset() — при неудачных проверках связности подряд
 * автоматически переходит к следующему пресету в этом списке.
 */
val AUTO_SWITCH_ORDER: List<String> = listOf(
    "universal", "minimal", "telegram", "whatsapp-ru", "youtube",
    "kz-telecom", "mts-ru", "beeline-ru", "rostelecom", "aggressive"
)

// ==============================================================================
// ConfigManager — хранение без Gson и androidx.preference
// ==============================================================================

object ConfigManager {

    private const val PREFS_NAME = "myvpn_prefs"
    private const val PREF_KEY = "bypass_config_v3"
    private const val BACKUP_FILE = "bypass_config_v4.json"

    fun loadConfig(context: Context): BypassConfig {
        val prefs = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
        val json = prefs.getString(PREF_KEY, null)
            ?: readBackupJson(context)
            ?: return PRESETS[0].config
        return try {
            fromJson(json)
        } catch (e: Exception) {
            try {
                readBackupJson(context)?.let { fromJson(it) } ?: PRESETS[0].config
            } catch (_: Exception) {
                PRESETS[0].config
            }
        }
    }

    fun saveConfig(context: Context, config: BypassConfig) {
        val json = toJson(config)
        val prefs = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
        prefs.edit().putString(PREF_KEY, json).apply()
        writeBackupJsonAtomic(context, json)
    }

    private fun readBackupJson(context: Context): String? {
        val primary = java.io.File(context.filesDir, BACKUP_FILE)
        val bak = java.io.File(context.filesDir, "$BACKUP_FILE.bak")
        val target = when {
            primary.exists() && primary.length() > 0 -> primary
            bak.exists() && bak.length() > 0 -> bak
            else -> return null
        }
        return try { target.readText(Charsets.UTF_8) } catch (_: Exception) { null }
    }

    private fun writeBackupJsonAtomic(context: Context, json: String) {
        val target = java.io.File(context.filesDir, BACKUP_FILE)
        val tmp = java.io.File(context.filesDir, "$BACKUP_FILE.tmp")
        val bak = java.io.File(context.filesDir, "$BACKUP_FILE.bak")
        try {
            java.io.FileOutputStream(tmp).use { fos ->
                fos.write(json.toByteArray(Charsets.UTF_8))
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
        } catch (_: Exception) {
            try { tmp.delete() } catch (_: Exception) {}
        }
    }

    fun loadPreset(id: String): BypassConfig =
        PRESETS.find { it.id == id }?.config ?: PRESETS[0].config

    // ── Простая JSON-сериализация через org.json (входит в Android SDK) ──

    private fun toJson(c: BypassConfig): String {
        val o = JSONObject()
        o.put("presetName", c.presetName)
        o.put("socksPort", c.socksPort)
        c.splitPosition?.let    { o.put("splitPosition", it) }
        c.disorderPosition?.let { o.put("disorderPosition", it) }
        c.oobPosition?.let      { o.put("oobPosition", it) }
        o.put("fakeEnabled", c.fakeEnabled)
        o.put("fakeTtl", c.fakeTtl)
        o.put("dropSack", c.dropSack)
        c.tlsRec?.let   { o.put("tlsRec", it) }
        c.modHttp?.let  { o.put("modHttp", it) }
        c.autoMode?.let { o.put("autoMode", it) }
        c.udpFakeCount?.let { o.put("udpFakeCount", it) }
        o.put("dnsInterceptEnabled", c.dnsInterceptEnabled)
        o.put("decoyEnabled", c.decoyEnabled)
        o.put("deadHostsEnabled", c.deadHostsEnabled)
        o.put("selectiveBypassEnabled", c.selectiveBypassEnabled)
        o.put("excludeBankingApps", c.excludeBankingApps)
        o.put("ephemeralSocksPort", c.ephemeralSocksPort)
        o.put("autoStartOnBoot", c.autoStartOnBoot)
        o.put("telegramBridgeEnabled", c.telegramBridgeEnabled)
        o.put("telegramCfDomain", c.telegramCfDomain)
        val arr = org.json.JSONArray()
        c.allowedApps.forEach { arr.put(it) }
        o.put("allowedApps", arr)
        return o.toString()
    }

    private fun fromJson(json: String): BypassConfig {
        val o = JSONObject(json)
        val apps = mutableListOf<String>()
        val arr = o.optJSONArray("allowedApps")
        if (arr != null) {
            for (i in 0 until arr.length()) apps.add(arr.getString(i))
        }
        return BypassConfig(
            presetName             = o.optString("presetName", "universal"),
            socksPort              = o.optInt("socksPort", 1080),
            splitPosition          = o.optString("splitPosition").ifEmpty { null },
            disorderPosition       = o.optString("disorderPosition").ifEmpty { null },
            oobPosition            = o.optString("oobPosition").ifEmpty { null },
            fakeEnabled            = o.optBoolean("fakeEnabled", false),
            fakeTtl                = o.optInt("fakeTtl", 8),
            dropSack               = o.optBoolean("dropSack", false),
            tlsRec                 = o.optString("tlsRec").ifEmpty { null },
            modHttp                = o.optString("modHttp").ifEmpty { null },
            autoMode               = o.optString("autoMode").ifEmpty { null },
            udpFakeCount           = if (o.has("udpFakeCount")) o.getInt("udpFakeCount") else null,
            allowedApps            = apps,
            dnsInterceptEnabled    = o.optBoolean("dnsInterceptEnabled", true),
            decoyEnabled           = o.optBoolean("decoyEnabled", true),
            deadHostsEnabled       = o.optBoolean("deadHostsEnabled", true),
            selectiveBypassEnabled = o.optBoolean("selectiveBypassEnabled", true),
            excludeBankingApps     = o.optBoolean("excludeBankingApps", true),
            ephemeralSocksPort     = o.optBoolean("ephemeralSocksPort", true),
            autoStartOnBoot        = o.optBoolean("autoStartOnBoot", false),
            telegramBridgeEnabled  = o.optBoolean("telegramBridgeEnabled", false),
            telegramCfDomain       = o.optString("telegramCfDomain", "")
        )
    }

    /**
     * Конвертирует BypassConfig в массив CLI-аргументов для ciadpi.
     */
    fun toCliArgs(config: BypassConfig): Array<String> {
        val args = mutableListOf<String>()
        args += listOf("-p", config.socksPort.toString())
        config.udpFakeCount?.let { args += listOf("-a", it.toString()) }
        config.splitPosition?.let    { args += listOf("-s", it) }
        config.disorderPosition?.let { args += listOf("-d", it) }
        config.oobPosition?.let      { args += listOf("-o", it) }
        if (config.fakeEnabled) {
            args += listOf("-f", "-t", config.fakeTtl.toString())
        }
        config.tlsRec?.let { args += listOf("-r", it) }
        config.modHttp?.let { args += listOf("-M", it) }
        if (config.dropSack) args += "-Y"
        config.autoMode?.let { args += listOf("-A", it) }
        return args.toTypedArray()
    }
}
