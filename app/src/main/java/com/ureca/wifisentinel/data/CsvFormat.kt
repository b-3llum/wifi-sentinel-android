package com.ureca.wifisentinel.data

import com.ureca.wifisentinel.detect.Assessment
import com.ureca.wifisentinel.model.Sample
import java.util.Locale

/**
 * One flat CSV row per sample. Header and values are built from the same list, so
 * they cannot drift apart. The first 30 columns match the macOS collectors.
 *
 * `verdict`, `score` and `evidence_codes` come from our own rules: drop them, and
 * the identifiers, before training a model.
 */
object CsvFormat {

    private fun columns(s: Sample?, a: Assessment?): List<Pair<String, Any?>> {
        val sc = s?.scan
        val p = s?.probe
        return listOf(
            "timestamp" to s?.timestamp,
            "collector" to s?.collector,
            "label" to s?.label,
            "venue" to s?.venue,
            "ssid" to sc?.ssid,
            "bssid" to sc?.bssid,
            "oui" to sc?.oui(),
            "locally_admin" to sc?.locallyAdministered(),
            "rssi_dbm" to sc?.rssiDbm,
            "frequency_mhz" to sc?.frequencyMhz,
            "band_ghz" to sc?.let { "%.1f".format(Locale.US, it.bandGhz()) },
            "security" to sc?.security,
            "siblings_same_ssid" to sc?.siblingsSameSsid,
            "times_seen" to sc?.timesSeen,
            "gateway_ip" to p?.gatewayIp,
            "gateway_mac" to p?.gatewayMac,
            "dhcp_dns" to p?.dhcpDns,
            "public_ip" to p?.publicIp,
            "public_asn_org" to p?.publicAsnOrg,
            "wan_hops" to p?.wanHops,
            "rtt_gateway_ms" to p?.rttGatewayMs,
            "rtt_wan_ms" to p?.rttWanMs,
            "rtt_wan_jitter_ms" to p?.rttWanJitterMs,
            "dns_hijack" to p?.dnsHijack,
            "dns_wildcard" to p?.dnsWildcard,
            "captive_portal" to p?.captivePortal,
            "tls_mitm" to p?.tlsMitm,
            "verdict" to a?.verdict,
            "score" to a?.let { "%.3f".format(Locale.US, it.score) },
            "evidence_codes" to a?.evidence?.map { it.code },
            // v2
            "schema_version" to s?.schemaVersion,
            "venue_id" to s?.venueId,
            "session_id" to s?.sessionId,
            "attack_setup" to s?.attackSetup,
            "rtt_gateway_method" to p?.rttGatewayMethod,
            "rtt_wan_method" to p?.rttWanMethod,
            "peers_probed" to p?.peersProbed,
            "peer_replied" to p?.peerReplied,
            "gw_mdns_replied" to p?.gwMdnsReplied,
            "gw_llmnr_replied" to p?.gwLlmnrReplied,
            "gw_ssdp_replied" to p?.gwSsdpReplied,
            "gw_service_names" to p?.gwServiceNames,
            "gw_port_22" to p?.gwPort22,
            "gw_port_53" to p?.gwPort53,
            "gw_port_80" to p?.gwPort80,
            "gw_ttl" to p?.gwTtl,
            "gw_ttl_class" to p?.gwTtlClass,
            "ipv6_ra_prefix_type" to p?.ipv6RaPrefixType,
            "gw_rtt_byte_slope_us_per_kb" to p?.gwRttByteSlopeUsPerKb,
            "rtt_byte_slope_us_per_kb" to p?.rttByteSlopeUsPerKb,
        )
    }

    val HEADER: String = columns(null, null).joinToString(",") { it.first }

    fun row(s: Sample, a: Assessment): String = columns(s, a).joinToString(",") { cell(it.second) }

    private fun cell(v: Any?): String = when (v) {
        null -> ""
        true -> "1"
        false -> "0"
        is Enum<*> -> v.name.lowercase(Locale.ROOT)
        is List<*> -> quote(v.joinToString("|"))
        else -> quote(v.toString())
    }

    /** Names come from the network, so flatten line breaks as well as quoting. */
    private fun quote(raw: String): String {
        val s = raw.replace('\n', ' ').replace('\r', ' ')
        return if (s.contains(',') || s.contains('"')) "\"${s.replace("\"", "\"\"")}\"" else s
    }
}
