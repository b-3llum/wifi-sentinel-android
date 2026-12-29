package com.ureca.wifisentinel.model

import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable

/**
 * The client-side feature schema — a byte-for-byte mirror of `ws-core`'s
 * `schema.rs`, so a sample written here parses in the Rust tooling and the two
 * collectors (Android phone, macOS) produce one comparable dataset.
 *
 * JSON field names are snake_case to match serde. Kotlin properties stay
 * camelCase and are mapped with @SerialName. Enum wire values match serde's
 * `rename_all = "snake_case"`.
 *
 * Everything here is observable by an *unrooted* phone: `ScanResult` data plus
 * L3/L7 probes sent as ordinary client traffic after associating. Nothing
 * transmits raw frames; this is detection-only.
 */

@Serializable
enum class Label {
    @SerialName("legit") LEGIT,
    @SerialName("rogue") ROGUE,
    @SerialName("unknown") UNKNOWN,
}

@Serializable
enum class Venue {
    @SerialName("cafe") CAFE,
    @SerialName("airport") AIRPORT,
    @SerialName("hotel") HOTEL,
    @SerialName("campus") CAMPUS,
    @SerialName("home") HOME,
    @SerialName("other") OTHER,
}

@Serializable
enum class Security(val strength: Int) {
    @SerialName("open") OPEN(0),
    @SerialName("wep") WEP(1),
    @SerialName("wpa2_psk") WPA2_PSK(2),
    @SerialName("wpa2_enterprise") WPA2_ENTERPRISE(3),
    @SerialName("wpa3") WPA3(4),
    @SerialName("other") OTHER(2),
}

@Serializable
data class ScanFeatures(
    val ssid: String,
    /** Lowercase colon-separated, e.g. "a4:2b:b0:11:22:33". */
    val bssid: String,
    @SerialName("rssi_dbm") val rssiDbm: Int,
    @SerialName("frequency_mhz") val frequencyMhz: Int,
    val security: Security,
    @SerialName("beacon_interval") val beaconInterval: Int? = null,
    @SerialName("siblings_same_ssid") val siblingsSameSsid: Int = 1,
    @SerialName("times_seen") val timesSeen: Int = 1,
) {
    /** Vendor OUI "aa:bb:cc", or null if the BSSID is malformed. */
    fun oui(): String? {
        val p = bssid.split(":")
        if (p.size != 6) return null
        return "${p[0]}:${p[1]}:${p[2]}".lowercase()
    }

    /** True if the locally-administered bit is set (software AP / randomized). */
    fun locallyAdministered(): Boolean? {
        val first = bssid.split(":").firstOrNull() ?: return null
        val b = first.toIntOrNull(16) ?: return null
        return b and 0x02 != 0
    }

    fun bandGhz(): Float = when (frequencyMhz) {
        in 2400..2500 -> 2.4f
        in 4900..5900 -> 5.0f
        in 5925..7125 -> 6.0f
        else -> 0.0f
    }
}

@Serializable
data class ProbeFeatures(
    @SerialName("gateway_ip") val gatewayIp: String? = null,
    @SerialName("gateway_mac") val gatewayMac: String? = null,
    @SerialName("dhcp_dns") val dhcpDns: List<String> = emptyList(),
    @SerialName("public_ip") val publicIp: String? = null,
    @SerialName("public_asn_org") val publicAsnOrg: String? = null,
    @SerialName("wan_hops") val wanHops: Int? = null,
    @SerialName("rtt_gateway_ms") val rttGatewayMs: Float? = null,
    @SerialName("rtt_wan_ms") val rttWanMs: Float? = null,
    @SerialName("rtt_wan_jitter_ms") val rttWanJitterMs: Float? = null,
    @SerialName("dns_hijack") val dnsHijack: Boolean? = null,
    @SerialName("dns_wildcard") val dnsWildcard: Boolean? = null,
    @SerialName("captive_portal") val captivePortal: Boolean? = null,
    @SerialName("tls_mitm") val tlsMitm: Boolean? = null,
)

@Serializable
data class Sample(
    val timestamp: Long,
    val collector: String,
    val label: Label,
    val venue: Venue,
    val scan: ScanFeatures,
    val probe: ProbeFeatures,
    val lat: Double? = null,
    val lon: Double? = null,
)
