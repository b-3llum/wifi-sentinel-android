package com.ureca.wifisentinel.data

import android.content.Context
import com.ureca.wifisentinel.detect.Assessment
import com.ureca.wifisentinel.model.Sample
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import java.io.File

/**
 * Append-only dataset writer, identical in format to the Rust `dataset.rs`:
 * `samples.jsonl` (lossless, the canonical record both collectors share) and
 * `samples.csv` (flattened, same 30-column header, for pandas / scikit-learn).
 *
 * Files land in the app's external files dir, so you can pull them with
 * `adb pull` and merge straight into the macOS collector's output.
 */
class DatasetWriter(ctx: Context) {

    private val dir = File(ctx.getExternalFilesDir(null), "wifi-sentinel-data").apply { mkdirs() }
    val jsonl = File(dir, "samples.jsonl")
    val csv = File(dir, "samples.csv")
    private val json = Json { encodeDefaults = true }

    fun count(): Int = if (jsonl.exists()) jsonl.readLines().count { it.isNotBlank() } else 0

    fun append(s: Sample, a: Assessment): Int {
        jsonl.appendText(json.encodeToString(s) + "\n")
        if (!csv.exists()) csv.appendText(CSV_HEADER + "\n")
        csv.appendText(csvRow(s, a) + "\n")
        return count()
    }

    private fun bool(b: Boolean?) = when (b) { true -> "1"; false -> "0"; null -> "" }
    private fun q(s: String) =
        if (s.contains(',') || s.contains('"')) "\"${s.replace("\"", "\"\"")}\"" else s

    private fun csvRow(s: Sample, a: Assessment): String {
        val sc = s.scan
        val p = s.probe
        val codes = a.evidence.joinToString("|") { it.code }
        return listOf(
            s.timestamp.toString(),
            q(s.collector),
            s.label.name.lowercase(),
            s.venue.name.lowercase(),
            q(sc.ssid),
            q(sc.bssid),
            q(sc.oui() ?: ""),
            bool(sc.locallyAdministered()),
            sc.rssiDbm.toString(),
            sc.frequencyMhz.toString(),
            "%.1f".format(sc.bandGhz()),
            sc.security.name.lowercase(),
            sc.siblingsSameSsid.toString(),
            sc.timesSeen.toString(),
            q(p.gatewayIp ?: ""),
            q(p.gatewayMac ?: ""),
            q(p.dhcpDns.joinToString("|")),
            q(p.publicIp ?: ""),
            q(p.publicAsnOrg ?: ""),
            p.wanHops?.toString() ?: "",
            p.rttGatewayMs?.toString() ?: "",
            p.rttWanMs?.toString() ?: "",
            p.rttWanJitterMs?.toString() ?: "",
            bool(p.dnsHijack),
            bool(p.dnsWildcard),
            bool(p.captivePortal),
            bool(p.tlsMitm),
            a.verdict.name.lowercase(),
            "%.3f".format(a.score),
            q(codes),
        ).joinToString(",")
    }

    companion object {
        const val CSV_HEADER =
            "timestamp,collector,label,venue,ssid,bssid,oui,locally_admin," +
                "rssi_dbm,frequency_mhz,band_ghz,security,siblings_same_ssid,times_seen," +
                "gateway_ip,gateway_mac,dhcp_dns,public_ip,public_asn_org,wan_hops," +
                "rtt_gateway_ms,rtt_wan_ms,rtt_wan_jitter_ms,dns_hijack,dns_wildcard,captive_portal,tls_mitm," +
                "verdict,score,evidence_codes"
    }
}
