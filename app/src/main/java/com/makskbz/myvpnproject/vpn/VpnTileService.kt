package com.makskbz.myvpnproject.vpn

import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.net.VpnService
import android.os.Build
import android.service.quicksettings.Tile
import android.service.quicksettings.TileService
import android.util.Log
import com.makskbz.myvpnproject.MainActivity

/**
 * VpnTileService — VPN_KBZMAX v4.0 CIS-MAX
 *
 * Android Quick Settings Tile (API 24+) allowing one-tap toggle of VPN_KBZMAX
 * directly from the system notification shade.
 */
class VpnTileService : TileService() {

    companion object {
        private const val TAG = "VpnTileService"

        fun requestTileUpdate(context: Context) {
            try {
                requestListeningState(
                    context.applicationContext,
                    ComponentName(context.applicationContext, VpnTileService::class.java)
                )
            } catch (e: Exception) {
                Log.d(TAG, "requestListeningState skipped: ${e.message}")
            }
        }
    }

    private val stateListener: (VpnRuntimeState) -> Unit = { state ->
        updateTileUi(state)
    }

    override fun onStartListening() {
        super.onStartListening()
        VpnStateStore.addListener(stateListener)
        updateTileUi(VpnStateStore.current)
    }

    override fun onStopListening() {
        VpnStateStore.removeListener(stateListener)
        super.onStopListening()
    }

    override fun onClick() {
        super.onClick()
        if (VpnStateStore.current.isRunning) {
            val stopIntent = Intent(this, BypassVpnService::class.java).apply {
                action = BypassVpnService.ACTION_STOP
            }
            startService(stopIntent)
            updateTileUi(VpnRuntimeState(isRunning = false))
            return
        }

        // Check if VPN permission has already been granted by the user.
        val prepareIntent = try {
            VpnService.prepare(this)
        } catch (e: Exception) {
            Log.w(TAG, "VpnService.prepare failed in tile: ${e.message}")
            null
        }

        if (prepareIntent != null) {
            // Permission dialog requires an Activity — open MainActivity.
            val launch = Intent(this, MainActivity::class.java).apply {
                addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
            }
            @Suppress("DEPRECATION")
            startActivityAndCollapse(launch)
            return
        }

        val saved = ConfigManager.loadConfig(this)
        val startIntent = Intent(this, BypassVpnService::class.java).apply {
            action = BypassVpnService.ACTION_START
            putExtra(BypassVpnService.EXTRA_PRESET_ID, "universal")
            putStringArrayListExtra(
                BypassVpnService.EXTRA_ALLOWED_APPS,
                ArrayList(saved.allowedApps)
            )
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            startForegroundService(startIntent)
        } else {
            startService(startIntent)
        }
        updateTileUi(VpnRuntimeState(isRunning = true))
    }

    private fun updateTileUi(state: VpnRuntimeState) {
        val tile = qsTile ?: return
        tile.label = "VPN_KBZMAX"
        tile.state = if (state.isRunning) Tile.STATE_ACTIVE else Tile.STATE_INACTIVE
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            tile.subtitle = if (state.isRunning) {
                "↓ ${VpnStateStore.formatSpeed(state.speedInBytesPerSec)}"
            } else {
                "Выкл"
            }
        }
        tile.updateTile()
    }
}
