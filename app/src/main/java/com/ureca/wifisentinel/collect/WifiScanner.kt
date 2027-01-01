package com.ureca.wifisentinel.collect

import android.annotation.SuppressLint
import android.content.Context
import android.net.wifi.WifiManager
import com.ureca.wifisentinel.model.ScanFeatures
import com.ureca.wifisentinel.model.Security

/**
 * Reads the currently-joined network from the L2 scan — the half of a sample a
 * phone sees without associating anywhere special. This is exactly the data in
 * Android's `ScanResult`, the ceiling for an unrooted device (no monitor mode).
 */
class WifiScanner(private val ctx: Context) {

    @SuppressLint("MissingPermission") // caller gates on ACCESS_FINE_LOCATION
    fun currentNetwork(): ScanFeatures {
        val wifi = ctx.applicationContext.getSystemService(Context.WIFI_SERVICE) as WifiManager
        val info = wifi.connectionInfo
        val bssid = info.bssid?.lowercase() ?: ""
        val ssid = info.ssid.trim('"').takeIf { it != "<unknown ssid>" } ?: ""

        // Match the scan list to recover security capabilities + siblings.
        val scans = runCatching { wifi.scanResults }.getOrDefault(emptyList())
        val mine = scans.firstOrNull { it.BSSID.equals(bssid, ignoreCase = true) }
        val siblings = scans.count { it.SSID == ssid && ssid.isNotEmpty() }

        return ScanFeatures(
            ssid = ssid,
            bssid = bssid,
            rssiDbm = info.rssi,
            frequencyMhz = info.frequency,
            security = mine?.let { securityOf(it.capabilities) } ?: Security.OTHER, // unknown, not open
            beaconInterval = null,
            siblingsSameSsid = siblings.coerceAtLeast(1),
            timesSeen = 1,
        )
    }

    private fun securityOf(caps: String): Security {
        val c = caps.uppercase()
        return when {
            c.contains("OWE") -> Security.OTHER // "enhanced open": encrypted, no password
            c.contains("SAE") || c.contains("WPA3") -> Security.WPA3
            c.contains("EAP") -> Security.WPA2_ENTERPRISE
            c.contains("WPA2") || c.contains("RSN") || c.contains("PSK") -> Security.WPA2_PSK
            c.contains("WEP") -> Security.WEP
            c.contains("WPA") -> Security.WPA2_PSK
            else -> Security.OPEN
        }
    }
}
