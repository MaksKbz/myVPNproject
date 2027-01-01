package com.makskbz.myvpnproject

import android.Manifest
import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import android.net.Uri
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.util.Log
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.makskbz.myvpnproject.vpn.BypassConfig
import com.makskbz.myvpnproject.vpn.BypassVpnService
import com.makskbz.myvpnproject.vpn.ConfigManager
import com.makskbz.myvpnproject.vpn.CrashLogger
import com.makskbz.myvpnproject.vpn.DomainNormalizer
import com.makskbz.myvpnproject.vpn.NetworkDiagnostics
import com.makskbz.myvpnproject.vpn.ProxyEngine
import com.makskbz.myvpnproject.vpn.TelegramWsBridge
import com.makskbz.myvpnproject.vpn.VpnRuntimeState
import com.makskbz.myvpnproject.vpn.VpnStateStore

data class AppItem(val name: String, val packageName: String)

private const val DEFAULT_PRESET_ID = "universal"

class MainActivity : ComponentActivity() {

    private val VPN_REQUEST_CODE = 1001
    private val NOTIF_PERMISSION_CODE = 2001
    private var selectedPackages = mutableStateListOf<String>()

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        CrashLogger.install(this)
        ProxyEngine.installCrashHandler(this)
        CrashLogger.checkpoint(this, "MainActivity.onCreate() — приложение запущено (v4.5.0)")

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            if (checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS)
                    != PackageManager.PERMISSION_GRANTED) {
                requestPermissions(
                    arrayOf(Manifest.permission.POST_NOTIFICATIONS),
                    NOTIF_PERMISSION_CODE
                )
            }
        }

        val savedConfig = ConfigManager.loadConfig(this)
        selectedPackages.addAll(savedConfig.allowedApps)
        if (savedConfig.telegramBridgeEnabled && !TelegramWsBridge.isRunning()) {
            try {
                TelegramWsBridge.start(this, cloudflareDomain = savedConfig.telegramCfDomain)
            } catch (e: Exception) {
                Log.w("MainActivity", "TelegramWsBridge auto-resume failed: ${e.message}")
            }
        }

        val installedApps = getInstalledAppsList()

        val javaCrash = CrashLogger.readJavaCrashLog(this)
        val nativeCrash = CrashLogger.readNativeCrashLog(this)
        val checkpointsLog = CrashLogger.readCheckpointLog(this)

        setContent {
            MaterialTheme {
                Surface(
                    modifier = Modifier.fillMaxSize(),
                    color = MaterialTheme.colorScheme.background
                ) {
                    MainScreen(
                        initialConfig    = savedConfig,
                        installedApps    = installedApps,
                        selectedPackages = selectedPackages,
                        onStartVpn       = { requestVpnPermission() },
                        onStopVpn        = { stopVpnService() },
                        onSaveApps       = { savePreservingUserSettings() },
                        onUpdateConfig   = { updated ->
                            ConfigManager.saveConfig(this, updated.copy(allowedApps = selectedPackages.toList()))
                        },
                        onOpenTelegramProxy = { uriStr -> openExternalUri(uriStr) },
                        javaCrashLog     = javaCrash,
                        nativeCrashLog   = nativeCrash,
                        checkpointsLog   = checkpointsLog,
                        onClearCrashLogs = { CrashLogger.clearAll(this) },
                        onCopyToClipboard = { text -> copyToClipboard(CrashLogger.sanitizeForShare(text)) }
                    )
                }
            }
        }
    }

    private fun savePreservingUserSettings(): BypassConfig {
        val current = ConfigManager.loadConfig(this)
        val updated = ConfigManager.loadPreset(DEFAULT_PRESET_ID).copy(
            allowedApps           = selectedPackages.toList(),
            excludeBankingApps    = current.excludeBankingApps,
            ephemeralSocksPort    = current.ephemeralSocksPort,
            autoStartOnBoot       = current.autoStartOnBoot,
            telegramBridgeEnabled = current.telegramBridgeEnabled,
            telegramCfDomain      = current.telegramCfDomain
        )
        ConfigManager.saveConfig(this, updated)
        return updated
    }

    private fun openExternalUri(uriStr: String) {
        try {
            startActivity(Intent(Intent.ACTION_VIEW, Uri.parse(uriStr)))
        } catch (e: Exception) {
            Log.w("MainActivity", "Failed to open URI $uriStr: ${e.message}")
            copyToClipboard(uriStr)
        }
    }

    private fun copyToClipboard(text: String) {
        try {
            val cm = getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
            cm.setPrimaryClip(ClipData.newPlainText("vpn_kbzmax", text))
        } catch (e: Exception) {
            Log.e("MainActivity", "Clipboard copy failed", e)
        }
    }

    private fun getInstalledAppsList(): List<AppItem> {
        val pm = packageManager
        return try {
            pm.getInstalledApplications(PackageManager.GET_META_DATA)
                .filter { app ->
                    val isSystem = (app.flags and ApplicationInfo.FLAG_SYSTEM) != 0
                    val isEssential = listOf(
                        "chrome", "browser", "opera", "firefox",
                        "discord", "telegram", "youtube", "instagram", "tiktok",
                        "whatsapp"
                    ).any { app.packageName.contains(it) }
                    !isSystem || isEssential
                }
                .map { AppItem(it.loadLabel(pm).toString(), it.packageName) }
                .sortedBy { it.name }
        } catch (e: Exception) {
            Log.e("MainActivity", "Error loading apps", e)
            emptyList()
        }
    }

    private fun requestVpnPermission() {
        CrashLogger.checkpoint(this, "MainActivity: 'Запустить VPN' нажата, requestVpnPermission()")
        val intent = VpnService.prepare(this)
        if (intent != null) startActivityForResult(intent, VPN_REQUEST_CODE)
        else onActivityResult(VPN_REQUEST_CODE, RESULT_OK, null)
    }

    private fun stopVpnService() {
        startService(Intent(this, BypassVpnService::class.java).apply {
            action = BypassVpnService.ACTION_STOP
        })
    }

    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        super.onActivityResult(requestCode, resultCode, data)
        CrashLogger.checkpoint(this, "MainActivity.onActivityResult: requestCode=$requestCode resultCode=$resultCode")
        if (requestCode == VPN_REQUEST_CODE && resultCode == RESULT_OK) {
            savePreservingUserSettings()
            startService(Intent(this, BypassVpnService::class.java).apply {
                action = BypassVpnService.ACTION_START
                putExtra(BypassVpnService.EXTRA_PRESET_ID, DEFAULT_PRESET_ID)
                putStringArrayListExtra(
                    BypassVpnService.EXTRA_ALLOWED_APPS,
                    ArrayList(selectedPackages)
                )
            })
        }
    }
}

// ==============================================================================
// UI: Jetpack Compose — v4.5 CIS-MAX
// Главный экран остаётся максимально чистым (1 кнопка + скорость + 2 вкладки):
//   0 — Приложения (раздельное туннелирование)
//   1 — Инструменты и Справка (Telegram-мост, Проверка сети, Мои домены, Защита)
// ==============================================================================

@Composable
fun MainScreen(
    initialConfig: BypassConfig,
    installedApps: List<AppItem>,
    selectedPackages: MutableList<String>,
    onStartVpn: () -> Unit,
    onStopVpn: () -> Unit,
    onSaveApps: () -> Unit,
    onUpdateConfig: (BypassConfig) -> Unit,
    onOpenTelegramProxy: (String) -> Unit,
    javaCrashLog: String? = null,
    nativeCrashLog: String? = null,
    checkpointsLog: String? = null,
    onClearCrashLogs: () -> Unit = {},
    onCopyToClipboard: (String) -> Unit = {}
) {
    var vpnState by remember { mutableStateOf(VpnStateStore.current) }
    var tabIndex by remember { mutableStateOf(0) }
    var configState by remember { mutableStateOf(initialConfig) }

    DisposableEffect(Unit) {
        val listener: (VpnRuntimeState) -> Unit = { next -> vpnState = next }
        VpnStateStore.addListener(listener)
        onDispose { VpnStateStore.removeListener(listener) }
    }

    val isRunning = vpnState.isRunning

    Column(
        modifier = Modifier
            .fillMaxSize()
            .padding(horizontal = 16.dp, vertical = 8.dp),
        horizontalAlignment = Alignment.CenterHorizontally
    ) {
        Text(
            text = "VPN_KBZMAX",
            fontSize = 26.sp,
            fontWeight = FontWeight.Bold,
            color = MaterialTheme.colorScheme.primary
        )
        Text(
            text = "Обход блокировок \u2022 автоматический подбор метода",
            fontSize = 12.sp,
            color = Color.Gray,
            modifier = Modifier.padding(bottom = 12.dp)
        )

        Button(
            onClick = {
                if (isRunning) { onStopVpn() }
                else           { onSaveApps(); onStartVpn() }
            },
            modifier = Modifier.fillMaxWidth().height(52.dp),
            colors = ButtonDefaults.buttonColors(
                containerColor = if (isRunning) Color(0xFFE91E63) else Color(0xFF4CAF50)
            )
        ) {
            Text(
                text = if (isRunning) "\u23f9 ОСТАНОВИТЬ VPN" else "\u25b6 ЗАПУСТИТЬ VPN",
                fontSize = 16.sp,
                fontWeight = FontWeight.Bold,
                color = Color.White
            )
        }

        val statusLine = if (isRunning) {
            val down = VpnStateStore.formatSpeed(vpnState.speedInBytesPerSec)
            val up = VpnStateStore.formatSpeed(vpnState.speedOutBytesPerSec)
            "\u25cf Активен \u2022 \u2193 $down \u2022 \u2191 $up \u2022 соед.: ${vpnState.stats.activeConns}"
        } else {
            "\u25cb Остановлен"
        }

        Text(
            text = statusLine,
            fontSize = 13.sp,
            color = if (isRunning) Color(0xFF4CAF50) else Color.Gray,
            modifier = Modifier.padding(vertical = 8.dp)
        )

        TabRow(selectedTabIndex = tabIndex) {
            Tab(selected = tabIndex == 0, onClick = { tabIndex = 0 }) {
                Text(
                    "Приложения (${selectedPackages.size})",
                    modifier = Modifier.padding(10.dp),
                    fontWeight = FontWeight.Bold
                )
            }
            Tab(selected = tabIndex == 1, onClick = { tabIndex = 1 }) {
                Text("Инструменты", modifier = Modifier.padding(10.dp), fontWeight = FontWeight.Bold)
            }
        }

        Spacer(modifier = Modifier.height(12.dp))

        when (tabIndex) {
            0 -> AppsTab(installedApps, selectedPackages)
            1 -> ToolsAndHelpTab(
                config = configState,
                onConfigChange = { next ->
                    configState = next
                    onUpdateConfig(next)
                },
                onOpenTelegramProxy = onOpenTelegramProxy,
                javaCrashLog = javaCrashLog,
                nativeCrashLog = nativeCrashLog,
                checkpointsLog = checkpointsLog,
                onClearCrashLogs = onClearCrashLogs,
                onCopyToClipboard = onCopyToClipboard
            )
        }
    }
}

@Composable
fun AppsTab(
    installedApps: List<AppItem>,
    selectedPackages: MutableList<String>
) {
    var query by remember { mutableStateOf("") }
    val filteredApps = remember(query, installedApps) {
        if (query.isBlank()) installedApps
        else installedApps.filter {
            it.name.contains(query, ignoreCase = true) ||
            it.packageName.contains(query, ignoreCase = true)
        }
    }

    Column(modifier = Modifier.fillMaxSize()) {
        OutlinedTextField(
            value = query,
            onValueChange = { query = it },
            modifier = Modifier
                .fillMaxWidth()
                .padding(bottom = 8.dp),
            placeholder = { Text("Поиск приложения\u2026") },
            singleLine = true,
            leadingIcon = { Text("\uD83D\uDD0D", fontSize = 16.sp) },
            trailingIcon = {
                if (query.isNotEmpty()) {
                    IconButton(onClick = { query = "" }) {
                        Text("\u2715", fontSize = 14.sp)
                    }
                }
            },
            keyboardOptions = KeyboardOptions(imeAction = ImeAction.Search)
        )

        if (filteredApps.isEmpty()) {
            Box(
                modifier = Modifier.fillMaxSize(),
                contentAlignment = Alignment.Center
            ) {
                Text("Ничего не найдено", color = Color.Gray, fontSize = 13.sp)
            }
        } else {
            LazyColumn(modifier = Modifier.fillMaxSize()) {
                items(filteredApps, key = { it.packageName }) { app ->
                    val isChecked = selectedPackages.contains(app.packageName)
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .clickable {
                                if (isChecked) selectedPackages.remove(app.packageName)
                                else           selectedPackages.add(app.packageName)
                            }
                            .padding(vertical = 8.dp, horizontal = 4.dp),
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Checkbox(
                            checked = isChecked,
                            onCheckedChange = { checked ->
                                if (checked) selectedPackages.add(app.packageName)
                                else         selectedPackages.remove(app.packageName)
                            }
                        )
                        Spacer(Modifier.width(10.dp))
                        Column {
                            Text(app.name, fontWeight = FontWeight.Bold, fontSize = 14.sp)
                            Text(app.packageName, fontSize = 11.sp, color = Color.Gray)
                        }
                    }
                    HorizontalDivider()
                }
            }
        }
    }
}

@Composable
fun ToolsAndHelpTab(
    config: BypassConfig,
    onConfigChange: (BypassConfig) -> Unit,
    onOpenTelegramProxy: (String) -> Unit,
    javaCrashLog: String? = null,
    nativeCrashLog: String? = null,
    checkpointsLog: String? = null,
    onClearCrashLogs: () -> Unit = {},
    onCopyToClipboard: (String) -> Unit = {}
) {
    val scroll = rememberScrollState()
    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(scroll)
    ) {
        TelegramBridgeCard(
            config = config,
            onConfigChange = onConfigChange,
            onOpenTelegramProxy = onOpenTelegramProxy
        )
        Spacer(Modifier.height(12.dp))

        NetworkDiagnosticsCard(onCopyToClipboard = onCopyToClipboard)
        Spacer(Modifier.height(12.dp))

        CustomDomainsCard(onCopyToClipboard = onCopyToClipboard)
        Spacer(Modifier.height(12.dp))

        ProtectionSettingsCard(config = config, onConfigChange = onConfigChange)
        Spacer(Modifier.height(12.dp))

        // Практическая справка
        Card(
            modifier = Modifier.fillMaxWidth(),
            colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceVariant)
        ) {
            Column(modifier = Modifier.padding(16.dp)) {
                Text(
                    "Как пользоваться",
                    fontWeight = FontWeight.Bold, fontSize = 15.sp,
                    color = MaterialTheme.colorScheme.primary
                )
                Spacer(Modifier.height(8.dp))
                Text(
                    "1. На вкладке \u2018Приложения\u2019 выберите браузеры и\n" +
                    "   приложения для обхода (либо оставьте пустым —\n" +
                    "   тогда пойдут все, кроме банков и госсервисов).\n\n" +
                    "2. Нажмите \u2018ЗАПУСТИТЬ VPN\u2019. Приложение само\n" +
                    "   подбирает и запоминает лучшую стратегию\n" +
                    "   отдельно для Wi-Fi и мобильного интернета.\n\n" +
                    "3. Для Telegram можно включить отдельный мост\n" +
                    "   выше (работает даже без включения VPN).\n\n" +
                    "Важно: это локальный DPI-обход без внешнего\n" +
                    "сервера (IP не меняется), поэтому сервисы с\n" +
                    "геоблокировкой по IP (Claude/ChatGPT) требуют\n" +
                    "отдельный зарубежный прокси. При переводах в\n" +
                    "банках рекомендуем оставлять исключение банков\n" +
                    "включённым (правила 210-ФЗ).",
                    fontSize = 13.sp,
                    lineHeight = 19.sp
                )
            }
        }

        Spacer(Modifier.height(12.dp))

        DiagnosticLogCard(
            javaCrashLog = javaCrashLog,
            nativeCrashLog = nativeCrashLog,
            checkpointsLog = checkpointsLog,
            onClearCrashLogs = onClearCrashLogs,
            onCopyToClipboard = onCopyToClipboard
        )
        Spacer(Modifier.height(16.dp))
    }
}

@Composable
private fun TelegramBridgeCard(
    config: BypassConfig,
    onConfigChange: (BypassConfig) -> Unit,
    onOpenTelegramProxy: (String) -> Unit
) {
    val ctx = LocalContext.current
    var bridgeRunning by remember { mutableStateOf(TelegramWsBridge.isRunning()) }
    var testStatus by remember { mutableStateOf<String?>(null) }
    var testing by remember { mutableStateOf(false) }
    var showCfAdvanced by remember { mutableStateOf(false) }
    var cfInput by remember(config.telegramCfDomain) { mutableStateOf(config.telegramCfDomain) }
    val mainHandler = remember { Handler(Looper.getMainLooper()) }

    Card(
        modifier = Modifier.fillMaxWidth(),
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceVariant)
    ) {
        Column(modifier = Modifier.padding(16.dp)) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.SpaceBetween
            ) {
                Column(modifier = Modifier.weight(1f)) {
                    Text(
                        "Ускоритель Telegram",
                        fontWeight = FontWeight.Bold, fontSize = 15.sp,
                        color = MaterialTheme.colorScheme.primary
                    )
                    Text(
                        if (bridgeRunning)
                            "Локальный MTProto\u2192WS активен (порт ${TelegramWsBridge.listeningPort})"
                        else
                            "Работает без VPN через официальные WebSocket-шлюзы",
                        fontSize = 12.sp, color = Color.Gray
                    )
                }
                Switch(
                    checked = bridgeRunning,
                    onCheckedChange = { enable ->
                        if (enable) {
                            TelegramWsBridge.start(ctx, cloudflareDomain = cfInput)
                            bridgeRunning = TelegramWsBridge.isRunning()
                        } else {
                            TelegramWsBridge.stop()
                            bridgeRunning = false
                        }
                        onConfigChange(config.copy(telegramBridgeEnabled = enable, telegramCfDomain = cfInput))
                    }
                )
            }

            if (bridgeRunning) {
                Spacer(Modifier.height(10.dp))
                Row(modifier = Modifier.fillMaxWidth()) {
                    Button(
                        onClick = { onOpenTelegramProxy(TelegramWsBridge.buildProxyUri(ctx)) },
                        modifier = Modifier.weight(1f)
                    ) {
                        Text("Подключить в TG", fontSize = 12.sp)
                    }
                    Spacer(Modifier.width(8.dp))
                    OutlinedButton(
                        onClick = {
                            if (testing) return@OutlinedButton
                            testing = true
                            testStatus = "Проверка DC2\u2026"
                            Thread {
                                val res = TelegramWsBridge.selfTest(ctx)
                                mainHandler.post {
                                    testing = false
                                    testStatus = (if (res.ok) "\u2713 " else "\u2717 ") + res.message
                                }
                            }.start()
                        },
                        modifier = Modifier.weight(1f)
                    ) {
                        Text(if (testing) "Тест\u2026" else "Проверить мост", fontSize = 12.sp)
                    }
                }
                if (testStatus != null) {
                    Spacer(Modifier.height(6.dp))
                    Text(testStatus!!, fontSize = 12.sp, color = MaterialTheme.colorScheme.onSurfaceVariant)
                }
            }

            Spacer(Modifier.height(6.dp))
            TextButton(
                onClick = { showCfAdvanced = !showCfAdvanced },
                contentPadding = PaddingValues(0.dp)
            ) {
                Text(
                    if (showCfAdvanced) "Скрыть резервный Cloudflare-домен"
                    else "Резервный Cloudflare-домен (опционально)",
                    fontSize = 12.sp
                )
            }
            if (showCfAdvanced) {
                OutlinedTextField(
                    value = cfInput,
                    onValueChange = { cfInput = it },
                    modifier = Modifier.fillMaxWidth(),
                    placeholder = { Text("example.com (SSL: Flexible)") },
                    singleLine = true
                )
                Spacer(Modifier.height(6.dp))
                OutlinedButton(
                    onClick = {
                        val norm = DomainNormalizer.normalize(cfInput) ?: ""
                        cfInput = norm
                        TelegramWsBridge.setCloudflareDomain(norm)
                        onConfigChange(config.copy(telegramCfDomain = norm))
                    },
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Text("Сохранить домен", fontSize = 12.sp)
                }
            }
        }
    }
}

@Composable
private fun NetworkDiagnosticsCard(
    onCopyToClipboard: (String) -> Unit
) {
    val ctx = LocalContext.current
    var running by remember { mutableStateOf(false) }
    var progress by remember { mutableStateOf<String?>(null) }
    var reportText by remember { mutableStateOf<String?>(null) }
    val mainHandler = remember { Handler(Looper.getMainLooper()) }

    Card(
        modifier = Modifier.fillMaxWidth(),
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceVariant)
    ) {
        Column(modifier = Modifier.padding(16.dp)) {
            Text(
                "Диагностика сети",
                fontWeight = FontWeight.Bold, fontSize = 15.sp,
                color = MaterialTheme.colorScheme.primary
            )
            Spacer(Modifier.height(4.dp))
            Text(
                "Проверяет Private DNS, DoH (ECS), постквантовый TLS Chrome, заморозку 16 КБ и дата-центры Telegram.",
                fontSize = 12.sp, color = Color.Gray
            )
            Spacer(Modifier.height(8.dp))
            Button(
                onClick = {
                    if (running) return@Button
                    running = true
                    progress = "Запуск диагностики\u2026"
                    reportText = null
                    Thread {
                        val report = NetworkDiagnostics.runFullCheck(ctx) { step ->
                            mainHandler.post { progress = step }
                        }
                        val formatted = report.formatText()
                        mainHandler.post {
                            running = false
                            progress = null
                            reportText = formatted
                        }
                    }.start()
                },
                enabled = !running,
                modifier = Modifier.fillMaxWidth()
            ) {
                Text(if (running) (progress ?: "Проверка\u2026") else "Проверить сеть", fontSize = 13.sp)
            }

            if (reportText != null) {
                Spacer(Modifier.height(8.dp))
                Text(
                    reportText!!,
                    fontSize = 11.sp,
                    fontFamily = FontFamily.Monospace,
                    lineHeight = 15.sp,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
                Spacer(Modifier.height(8.dp))
                OutlinedButton(
                    onClick = { onCopyToClipboard(reportText!!) },
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Text("Копировать отчёт", fontSize = 12.sp)
                }
            }
        }
    }
}

@Composable
private fun CustomDomainsCard(
    onCopyToClipboard: (String) -> Unit
) {
    val ctx = LocalContext.current
    var inputText by remember { mutableStateOf("") }
    var statusMsg by remember { mutableStateOf<String?>(null) }
    var domains by remember { mutableStateOf(ProxyEngine.readUserBlacklist(ctx)) }
    var expanded by remember { mutableStateOf(false) }

    Card(
        modifier = Modifier.fillMaxWidth(),
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceVariant)
    ) {
        Column(modifier = Modifier.padding(16.dp)) {
            Text(
                "Мои сайты для обхода (${domains.size})",
                fontWeight = FontWeight.Bold, fontSize = 15.sp,
                color = MaterialTheme.colorScheme.primary
            )
            Spacer(Modifier.height(4.dp))
            Text(
                "Вставьте ссылку, домен или список (поддерживаются URL и кириллица).",
                fontSize = 12.sp, color = Color.Gray
            )
            Spacer(Modifier.height(8.dp))
            OutlinedTextField(
                value = inputText,
                onValueChange = { inputText = it },
                modifier = Modifier.fillMaxWidth(),
                placeholder = { Text("https://example.com или список доменов") },
                maxLines = 3
            )
            Spacer(Modifier.height(8.dp))
            Row(modifier = Modifier.fillMaxWidth()) {
                Button(
                    onClick = {
                        val (added, skipped) = ProxyEngine.importUserBlacklist(ctx, inputText)
                        domains = ProxyEngine.readUserBlacklist(ctx)
                        statusMsg = "Добавлено: $added" + if (skipped > 0) " (пропущено некорректных: $skipped)" else ""
                        if (added > 0) inputText = ""
                    },
                    modifier = Modifier.weight(1f)
                ) {
                    Text("Добавить", fontSize = 12.sp)
                }
                Spacer(Modifier.width(8.dp))
                OutlinedButton(
                    onClick = {
                        val exported = domains.joinToString("\n")
                        onCopyToClipboard(exported)
                        statusMsg = "Список (${domains.size}) скопирован в буфер"
                    },
                    enabled = domains.isNotEmpty(),
                    modifier = Modifier.weight(1f)
                ) {
                    Text("Экспорт", fontSize = 12.sp)
                }
            }
            if (statusMsg != null) {
                Spacer(Modifier.height(6.dp))
                Text(statusMsg!!, fontSize = 12.sp, color = MaterialTheme.colorScheme.onSurfaceVariant)
            }
            if (domains.isNotEmpty()) {
                TextButton(
                    onClick = { expanded = !expanded },
                    contentPadding = PaddingValues(0.dp)
                ) {
                    Text(if (expanded) "Скрыть список" else "Показать сохранённые домены", fontSize = 12.sp)
                }
                if (expanded) {
                    Text(
                        domains.joinToString("\n"),
                        fontSize = 11.sp,
                        fontFamily = FontFamily.Monospace,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }
            }
        }
    }
}

@Composable
private fun ProtectionSettingsCard(
    config: BypassConfig,
    onConfigChange: (BypassConfig) -> Unit
) {
    Card(
        modifier = Modifier.fillMaxWidth(),
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceVariant)
    ) {
        Column(modifier = Modifier.padding(16.dp)) {
            Text(
                "Защита и автозапуск",
                fontWeight = FontWeight.Bold, fontSize = 15.sp,
                color = MaterialTheme.colorScheme.primary
            )
            Spacer(Modifier.height(8.dp))

            SettingToggleRow(
                title = "Исключать банки и госсервисы",
                subtitle = "Сбер, Т-Банк, ВТБ, Kaspi, Госуслуги напрямую (210-ФЗ)",
                checked = config.excludeBankingApps,
                onCheckedChange = { onConfigChange(config.copy(excludeBankingApps = it)) }
            )
            HorizontalDivider(modifier = Modifier.padding(vertical = 6.dp))
            SettingToggleRow(
                title = "Случайный локальный порт",
                subtitle = "Скрывает локальный прокси от сканеров порта 1080",
                checked = config.ephemeralSocksPort,
                onCheckedChange = { onConfigChange(config.copy(ephemeralSocksPort = it)) }
            )
            HorizontalDivider(modifier = Modifier.padding(vertical = 6.dp))
            SettingToggleRow(
                title = "Автозапуск после перезагрузки",
                subtitle = "Поднимать обход автоматически при старте телефона",
                checked = config.autoStartOnBoot,
                onCheckedChange = { onConfigChange(config.copy(autoStartOnBoot = it)) }
            )
        }
    }
}

@Composable
private fun SettingToggleRow(
    title: String,
    subtitle: String,
    checked: Boolean,
    onCheckedChange: (Boolean) -> Unit
) {
    Row(
        modifier = Modifier.fillMaxWidth(),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.SpaceBetween
    ) {
        Column(modifier = Modifier.weight(1f).padding(end = 8.dp)) {
            Text(title, fontWeight = FontWeight.Medium, fontSize = 13.sp)
            Text(subtitle, fontSize = 11.sp, color = Color.Gray)
        }
        Switch(checked = checked, onCheckedChange = onCheckedChange)
    }
}

@Composable
private fun DiagnosticLogCard(
    javaCrashLog: String?,
    nativeCrashLog: String?,
    checkpointsLog: String?,
    onClearCrashLogs: () -> Unit,
    onCopyToClipboard: (String) -> Unit
) {
    var expanded by remember { mutableStateOf(false) }
    var cleared by remember { mutableStateOf(false) }

    val hasLog = !cleared && (!javaCrashLog.isNullOrBlank() || !nativeCrashLog.isNullOrBlank() || !checkpointsLog.isNullOrBlank())
    val combined = remember(javaCrashLog, nativeCrashLog, checkpointsLog) {
        buildString {
            if (!javaCrashLog.isNullOrBlank()) append(javaCrashLog).append("\n")
            if (!nativeCrashLog.isNullOrBlank()) append(nativeCrashLog).append("\n")
            if (!checkpointsLog.isNullOrBlank()) {
                append("=== KOTLIN CHECKPOINTS (последний = последний живой шаг) ===\n")
                append(checkpointsLog).append("\n")
            }
        }
    }

    Card(
        modifier = Modifier.fillMaxWidth(),
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceVariant)
    ) {
        Column(modifier = Modifier.padding(16.dp)) {
            Text(
                "Диагностический лог",
                fontWeight = FontWeight.Bold, fontSize = 15.sp,
                color = MaterialTheme.colorScheme.primary
            )
            Spacer(Modifier.height(6.dp))
            Text(
                if (hasLog)
                    "Обнаружен технический лог (секреты и токены\n" +
                    "автоматически вырезаются при копировании)."
                else
                    "Логов нет \u2014 сбоев с прошлого запуска не обнаружено.",
                fontSize = 12.sp,
                color = Color.Gray
            )

            if (hasLog) {
                Spacer(Modifier.height(8.dp))
                OutlinedButton(
                    onClick = { expanded = !expanded },
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Text(if (expanded) "Скрыть лог" else "Показать диагностический лог", fontSize = 12.sp)
                }

                if (expanded) {
                    Spacer(Modifier.height(8.dp))
                    Text(
                        CrashLogger.sanitizeForShare(combined.takeLast(8000)),
                        fontSize = 10.sp,
                        fontFamily = FontFamily.Monospace,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        modifier = Modifier
                            .heightIn(max = 260.dp)
                            .verticalScroll(rememberScrollState())
                    )
                    Spacer(Modifier.height(8.dp))
                    Row {
                        Button(
                            onClick = { onCopyToClipboard(combined) },
                            modifier = Modifier.weight(1f)
                        ) { Text("Копировать", fontSize = 12.sp) }
                        Spacer(Modifier.width(8.dp))
                        OutlinedButton(
                            onClick = {
                                onClearCrashLogs()
                                cleared = true
                                expanded = false
                            },
                            modifier = Modifier.weight(1f)
                        ) { Text("Очистить", fontSize = 12.sp) }
                    }
                }
            }
        }
    }
}
