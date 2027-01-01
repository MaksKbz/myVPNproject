package com.makskbz.myvpnproject.vpn

import java.util.Locale
import java.util.concurrent.CopyOnWriteArraySet

/**
 * Snapshot of live VPN state shared across BypassVpnService, MainActivity,
 * and Quick Settings VpnTileService without external reactive dependencies.
 */
data class VpnRuntimeState(
    val isRunning: Boolean = false,
    val activePreset: String = "universal",
    val speedInBytesPerSec: Double = 0.0,
    val speedOutBytesPerSec: Double = 0.0,
    val stats: NativeStats = NativeStats()
)

object VpnStateStore {

    @Volatile
    var current: VpnRuntimeState = VpnRuntimeState()
        private set

    private val listeners = CopyOnWriteArraySet<(VpnRuntimeState) -> Unit>()

    fun update(state: VpnRuntimeState) {
        current = state
        for (l in listeners) {
            try { l(state) } catch (_: Exception) {}
        }
    }

    fun setRunning(running: Boolean) {
        val next = if (running) {
            current.copy(isRunning = true)
        } else {
            VpnRuntimeState(isRunning = false)
        }
        update(next)
    }

    fun setActivePreset(preset: String) {
        update(current.copy(activePreset = preset))
    }

    fun addListener(listener: (VpnRuntimeState) -> Unit) {
        listeners.add(listener)
        try { listener(current) } catch (_: Exception) {}
    }

    fun removeListener(listener: (VpnRuntimeState) -> Unit) {
        listeners.remove(listener)
    }

    fun formatSpeed(bytesPerSec: Double): String {
        val bps = bytesPerSec.coerceAtLeast(0.0)
        return when {
            bps >= 1024.0 * 1024.0 -> String.format(Locale.US, "%.1f МБ/с", bps / (1024.0 * 1024.0))
            bps >= 1024.0 -> String.format(Locale.US, "%.0f КБ/с", bps / 1024.0)
            else -> String.format(Locale.US, "%.0f Б/с", bps)
        }
    }

    fun formatBytes(bytes: Long): String {
        val b = bytes.coerceAtLeast(0L).toDouble()
        return when {
            b >= 1024.0 * 1024.0 * 1024.0 -> String.format(Locale.US, "%.2f ГБ", b / (1024.0 * 1024.0 * 1024.0))
            b >= 1024.0 * 1024.0 -> String.format(Locale.US, "%.1f МБ", b / (1024.0 * 1024.0))
            b >= 1024.0 -> String.format(Locale.US, "%.0f КБ", b / 1024.0)
            else -> "${bytes.coerceAtLeast(0L)} Б"
        }
    }
}
