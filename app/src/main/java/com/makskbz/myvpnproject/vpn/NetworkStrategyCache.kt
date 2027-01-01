package com.makskbz.myvpnproject.vpn

import android.content.Context
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.os.Build
import android.telephony.TelephonyManager
import org.json.JSONObject
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit

/**
 * NetworkStrategyCache — VPN_KBZMAX v4.5 CIS-MAX
 *
 * Persists the winning DPI bypass preset separately per network type/operator
 * (e.g., `wifi` vs `cell:mts` vs `cell:kcell`) so switching between home Wi-Fi
 * and mobile data immediately applies the strategy that works best on that ISP.
 *
 * Also inspects Android Private DNS (`LinkProperties.isPrivateDnsActive`) so
 * diagnostics can warn users when a system Private DNS overrides ECS DoH.
 */
object NetworkStrategyCache {

    private const val PREFS_NAME = "myvpn_net_strategy_cache"
    private const val KEY_MAP = "network_presets_v1"

    data class PrivateDnsStatus(
        val active: Boolean,
        val serverName: String?
    )

    /**
     * Returns a stable non-PII bucket key for the currently active non-VPN
     * transport (e.g. `wifi`, `cell:25001`, `ethernet`, or `unknown`).
     */
    fun currentNetworkKey(context: Context): String {
        return try {
            val cm = context.getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager
                ?: return "unknown"
            val active = cm.activeNetwork ?: return "unknown"
            val caps = cm.getNetworkCapabilities(active) ?: return "unknown"
            when {
                caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) -> "wifi"
                caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) -> {
                    val tm = context.getSystemService(Context.TELEPHONY_SERVICE) as? TelephonyManager
                    val op = tm?.networkOperator?.takeIf { it.isNotBlank() }
                        ?: tm?.networkOperatorName?.lowercase()?.replace(Regex("[^a-z0-9]"), "")
                            ?.takeIf { it.isNotBlank() }
                        ?: "default"
                    "cell:$op"
                }
                caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET) -> "ethernet"
                else -> "other"
            }
        } catch (_: Exception) {
            "unknown"
        }
    }

    fun getBestPreset(context: Context, networkKey: String = currentNetworkKey(context)): String? {
        if (networkKey == "unknown") return null
        return try {
            val prefs = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            val json = prefs.getString(KEY_MAP, null) ?: return null
            val obj = JSONObject(json)
            obj.optString(networkKey).ifEmpty { null }
        } catch (_: Exception) {
            null
        }
    }

    fun saveBestPreset(context: Context, presetId: String, networkKey: String = currentNetworkKey(context)) {
        if (networkKey == "unknown" || presetId.isBlank()) return
        try {
            val prefs = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            val obj = try {
                JSONObject(prefs.getString(KEY_MAP, "{}") ?: "{}")
            } catch (_: Exception) {
                JSONObject()
            }
            obj.put(networkKey, presetId)
            prefs.edit().putString(KEY_MAP, obj.toString()).apply()
        } catch (_: Exception) {}
    }

    fun getAllCached(context: Context): Map<String, String> {
        return try {
            val prefs = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            val obj = JSONObject(prefs.getString(KEY_MAP, "{}") ?: "{}")
            val out = linkedMapOf<String, String>()
            val keys = obj.keys()
            while (keys.hasNext()) {
                val k = keys.next()
                out[k] = obj.optString(k)
            }
            out
        } catch (_: Exception) {
            emptyMap()
        }
    }

    /**
     * Checks whether Android System Private DNS (DoT) is active on the active
     * underlying network, which can override VPN DNS and break ECS GeoDNS.
     */
    fun detectPrivateDns(context: Context): PrivateDnsStatus {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.P) {
            return PrivateDnsStatus(false, null)
        }
        return try {
            val cm = context.getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager
                ?: return PrivateDnsStatus(false, null)
            val active = cm.activeNetwork ?: return PrivateDnsStatus(false, null)
            val lp = cm.getLinkProperties(active) ?: return PrivateDnsStatus(false, null)
            PrivateDnsStatus(lp.isPrivateDnsActive, lp.privateDnsServerName)
        } catch (_: Exception) {
            PrivateDnsStatus(false, null)
        }
    }

    /**
     * Requests a dedicated cellular non-VPN Network handle (NetFix Mobile technique)
     * so probes can test mobile carrier behavior even while the device is on Wi-Fi.
     */
    fun acquireCellularNetwork(context: Context, timeoutMs: Long = 5000L): Pair<Network?, (() -> Unit)?> {
        val cm = context.getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager
            ?: return Pair(null, null)
        val latch = CountDownLatch(1)
        var found: Network? = null
        val cb = object : ConnectivityManager.NetworkCallback() {
            override fun onAvailable(network: Network) {
                found = network
                latch.countDown()
            }
        }
        return try {
            val req = NetworkRequest.Builder()
                .addTransportType(NetworkCapabilities.TRANSPORT_CELLULAR)
                .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
                .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
                .build()
            cm.requestNetwork(req, cb)
            latch.await(timeoutMs, TimeUnit.MILLISECONDS)
            val release = {
                try { cm.unregisterNetworkCallback(cb) } catch (_: Exception) {}
            }
            if (found == null) {
                release()
                Pair(null, null)
            } else {
                Pair(found, release)
            }
        } catch (_: Exception) {
            Pair(null, null)
        }
    }
}
