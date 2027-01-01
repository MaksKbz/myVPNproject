package com.makskbz.myvpnproject.vpn

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.net.VpnService
import android.os.Build
import android.util.Log

/**
 * BootReceiver — VPN_KBZMAX v4.5 CIS-MAX
 *
 * Opt-in boot autostart (disabled by default in BypassConfig.autoStartOnBoot).
 * Starts BypassVpnService after device reboot only when the user explicitly
 * opted in AND Android VPN consent has already been granted (`prepare() == null`).
 */
class BootReceiver : BroadcastReceiver() {

    override fun onReceive(context: Context, intent: Intent?) {
        val action = intent?.action ?: return
        if (action != Intent.ACTION_BOOT_COMPLETED &&
            action != "android.intent.action.QUICKBOOT_POWERON") {
            return
        }
        try {
            val cfg = ConfigManager.loadConfig(context)
            if (cfg.telegramBridgeEnabled) {
                TelegramWsBridge.start(context, cloudflareDomain = cfg.telegramCfDomain)
            }
            if (!cfg.autoStartOnBoot) return
            if (VpnService.prepare(context) != null) {
                Log.w("BootReceiver", "VPN consent not granted — skipping boot autostart")
                return
            }
            val startIntent = Intent(context, BypassVpnService::class.java).apply {
                this.action = BypassVpnService.ACTION_START
                putExtra(BypassVpnService.EXTRA_PRESET_ID, cfg.presetName)
                putStringArrayListExtra(
                    BypassVpnService.EXTRA_ALLOWED_APPS,
                    ArrayList(cfg.allowedApps)
                )
            }
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                context.startForegroundService(startIntent)
            } else {
                context.startService(startIntent)
            }
        } catch (e: Exception) {
            Log.e("BootReceiver", "Boot autostart failed: ${e.message}")
        }
    }
}
