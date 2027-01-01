package com.ureca.wifisentinel.model

import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable

/**
 * The client-side feature schema. It extends `ws-core`'s `schema.rs`: every field
 * there exists here under the same name, so a sample written here still parses in
 * the Rust tooling. The fields marked "v2" are new, and the Rust tools ignore them
 * until they are ported.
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

/** Which lab setup produced a rogue sample (A-D in the data-collection diagram). */
@Serializable
enum class AttackSetup(val title: String) {
    @SerialName("none") NONE("None (legit)"),
    @SerialName("same_ssid") SAME_SSID("A: same name"),
    @SerialName("new_ssid") NEW_SSID("B: new name"),
    @SerialName("dns_spoof") DNS_SPOOF("C: DNS spoofing"),
    @SerialName("fake_portal") FAKE_PORTAL("D: fake login"),
    @SerialName("other") OTHER("Other"),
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

    // ---- v2. Null always means "not measured", never "no".
    /** "icmp" or "tcp": the two are not directly comparable. */
    @SerialName("rtt_gateway_method") val rttGatewayMethod: String? = null,
    @SerialName("rtt_wan_method") val rttWanMethod: String? = null,
    /** Client isolation: how many of own IP -1/+1 were tried, and whether any answered. */
    @SerialName("peers_probed") val peersProbed: Int? = null,
    @SerialName("peer_replied") val peerReplied: Boolean? = null,
    /** Service discovery answered by the gateway itself. */
    @SerialName("gw_mdns_replied") val gwMdnsReplied: Boolean? = null,
    @SerialName("gw_llmnr_replied") val gwLlmnrReplied: Boolean? = null,
    @SerialName("gw_ssdp_replied") val gwSsdpReplied: Boolean? = null,
    @SerialName("gw_service_names") val gwServiceNames: List<String> = emptyList(),
    /** "open", "closed" (refused) or "filtered" (no answer). */
    @SerialName("gw_port_22") val gwPort22: String? = null,
    @SerialName("gw_port_53") val gwPort53: String? = null,
    @SerialName("gw_port_80") val gwPort80: String? = null,
    @SerialName("gw_ttl") val gwTtl: Int? = null,
    @SerialName("gw_ttl_class") val gwTtlClass: Int? = null,
    /** "none", "link_local_only", "ula", "global" or "global_and_ula". */
    @SerialName("ipv6_ra_prefix_type") val ipv6RaPrefixType: String? = null,
    /** Extra round-trip time per 1000 extra bytes, to the gateway and to the WAN anchor. */
    @SerialName("gw_rtt_byte_slope_us_per_kb") val gwRttByteSlopeUsPerKb: Float? = null,
    @SerialName("rtt_byte_slope_us_per_kb") val rttByteSlopeUsPerKb: Float? = null,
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
    // ---- v2
    @SerialName("schema_version") val schemaVersion: Int = 2,
    /** One physical place, e.g. "starbucks-abington". Split train/test on this. */
    @SerialName("venue_id") val venueId: String = "",
    /** One visit to one network. Samples that share it are not independent. */
    @SerialName("session_id") val sessionId: String = "",
    @SerialName("attack_setup") val attackSetup: AttackSetup = AttackSetup.NONE,
)
