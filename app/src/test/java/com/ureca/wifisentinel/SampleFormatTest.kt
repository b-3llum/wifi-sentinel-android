package com.ureca.wifisentinel

import com.ureca.wifisentinel.data.CsvFormat
import com.ureca.wifisentinel.detect.Verdict
import com.ureca.wifisentinel.detect.assess
import com.ureca.wifisentinel.model.*
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.util.Locale

class SampleFormatTest {
    private fun sample(probe: ProbeFeatures = ProbeFeatures()) = Sample(
        1_700_000_000, "android", Label.ROGUE, Venue.CAFE,
        ScanFeatures("Cafe, Free", "a4:2b:b0:11:22:33", -60, 2437, Security.WPA2_PSK), probe,
        venueId = "cafe-1", sessionId = "ab12", attackSetup = AttackSetup.DNS_SPOOF,
    )

    private fun cells(s: Sample) =
        CsvFormat.HEADER.split(",").zip(
            CsvFormat.row(s, assess(s)).replace("\"Cafe, Free\"", "Cafe Free").split(","),
        ).toMap()

    @Test fun csvKeepsTheOriginalThirtyColumnsFirst() {
        assertTrue(CsvFormat.HEADER.startsWith(
            "timestamp,collector,label,venue,ssid,bssid,oui,locally_admin," +
                "rssi_dbm,frequency_mhz,band_ghz,security,siblings_same_ssid,times_seen," +
                "gateway_ip,gateway_mac,dhcp_dns,public_ip,public_asn_org,wan_hops," +
                "rtt_gateway_ms,rtt_wan_ms,rtt_wan_jitter_ms,dns_hijack,dns_wildcard,captive_portal,tls_mitm," +
                "verdict,score,evidence_codes,"))
    }

    @Test fun csvValues() {
        val old = Locale.getDefault()
        Locale.setDefault(Locale.FRANCE) // must not turn 2.4 into "2,4"
        try {
            val c = cells(sample(ProbeFeatures(peerReplied = true, gwSsdpReplied = false, gwServiceNames = listOf("x\ny"))))
            assertEquals(CsvFormat.HEADER.split(",").size, c.size)
            assertEquals("-60", c["rssi_dbm"])
            assertEquals("2.4", c["band_ghz"])
            assertEquals("wpa2_psk", c["security"])
            assertEquals("dns_spoof", c["attack_setup"])
            assertEquals("1", c["peer_replied"])
            assertEquals("0", c["gw_ssdp_replied"])
            assertEquals("", c["gw_mdns_replied"])
            assertEquals("x y", c["gw_service_names"])
        } finally {
            Locale.setDefault(old)
        }
    }

    @Test fun jsonRoundTripsAndOldLinesStillParse() {
        val json = Json { encodeDefaults = true }
        val s = sample(ProbeFeatures(gwTtl = 64))
        assertEquals(s, json.decodeFromString<Sample>(json.encodeToString(s)))
        val old = """{"timestamp":1,"collector":"mac","label":"legit","venue":"cafe","scan":{"ssid":"a","bssid":"b",""" +
            """"rssi_dbm":0,"frequency_mhz":0,"security":"open"},"probe":{"dhcp_dns":[]}}"""
        assertEquals("", json.decodeFromString<Sample>(old).venueId)
    }

    @Test fun loginPageIsNotProofOfAnAttack() {
        val hit = ProbeFeatures(dnsHijack = true, dnsWildcard = true, tlsMitm = true)
        assertEquals(Verdict.ROGUE, assess(sample(hit)).verdict)
        val portal = assess(sample(hit.copy(captivePortal = true)))
        assertEquals(Verdict.LEGIT, portal.verdict)
        assertTrue(portal.evidence.any { it.code == "PORTAL_INTERCEPT" })
    }
}
