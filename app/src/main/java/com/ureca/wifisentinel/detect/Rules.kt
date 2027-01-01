package com.ureca.wifisentinel.detect

import com.ureca.wifisentinel.model.Sample
import com.ureca.wifisentinel.model.Security

/**
 * On-device hybrid expert system — a faithful port of `ws-core`'s `rules.rs`.
 * Tier 1 hard rules are sound and force ROGUE with certainty; Tier 2 is a
 * bounded soft score. Each finding carries a plain-language `why`, so the app
 * (and later an LLM explainer) narrates the detector's own reasons.
 *
 * Keep this in lockstep with the Rust version: same codes, weights, thresholds.
 * One difference is still to be ported there: PORTAL_INTERCEPT below.
 */

enum class Verdict { LEGIT, SUSPICIOUS, ROGUE }
enum class Severity { CRITICAL, HIGH, MEDIUM, LOW }

data class Evidence(
    val code: String,
    val severity: Severity,
    val why: String,
    val weight: Float,
    val provable: Boolean,
)

data class Assessment(
    val verdict: Verdict,
    val score: Float,
    val evidence: List<Evidence>,
)

data class SsidContext(
    val strongestSecuritySeen: Security? = null,
    val knownOuis: List<String> = emptyList(),
)

private const val ROGUE_AT = 0.60f
private const val SUSPICIOUS_AT = 0.30f

fun assess(s: Sample, ctx: SsidContext = SsidContext()): Assessment {
    val ev = mutableListOf<Evidence>()

    // A login page answers DNS and HTTPS in place of the real servers until you sign
    // in, on honest networks too. So these checks prove nothing until after login.
    val portal = s.probe.captivePortal == true
    val intercepted = s.probe.tlsMitm == true || s.probe.dnsHijack == true || s.probe.dnsWildcard == true

    // ---- Tier 1: hard rules (sound) ------------------------------------
    if (!portal && s.probe.tlsMitm == true) {
        ev += Evidence(
            "TLS_MITM", Severity.CRITICAL,
            "A known HTTPS host presented a certificate that did not validate for it against the " +
                "public roots. Something on the path is terminating TLS; a legitimate AP forwards " +
                "encrypted bytes it cannot read.",
            0.0f, true,
        )
    }
    if (!portal && s.probe.dnsHijack == true) {
        ev += Evidence(
            "DNS_HIJACK", Severity.CRITICAL,
            "The network's resolver returned a private address for a well-known public website. " +
                "The network is rewriting DNS.",
            0.0f, true,
        )
    }
    if (!portal && s.probe.dnsWildcard == true) {
        ev += Evidence(
            "DNS_WILDCARD", Severity.CRITICAL,
            "A guaranteed-nonexistent domain resolved to a routable address. A correct resolver " +
                "returns NXDOMAIN; this one fabricates answers (forced portal or interception).",
            0.0f, true,
        )
    }
    if (ev.any { it.severity == Severity.CRITICAL }) {
        return Assessment(Verdict.ROGUE, 1.0f, ev)
    }

    // ---- Tier 2: soft signals ------------------------------------------
    var score = 0.0f
    fun add(code: String, sev: Severity, why: String, w: Float) {
        score += w
        ev += Evidence(code, sev, why, w, false)
    }

    if (s.scan.locallyAdministered() == true) {
        add(
            "SOFT_AP_MAC", Severity.MEDIUM,
            "The BSSID has the locally-administered bit set, typical of a software access point " +
                "(hostapd or a phone hotspot) rather than a hardware NIC.",
            0.25f,
        )
    }

    s.probe.publicAsnOrg?.lowercase()?.let { o ->
        val mobile = listOf("mobile", "cellular", "wireless", "lte", "t-mobile", "verizon",
            "orange", "vodafone", "at&t", "free mobile", "bouygues")
        if (mobile.any { o.contains(it) }) {
            add(
                "CARRIER_UPLINK", Severity.HIGH,
                "Public egress is on a mobile-carrier network (${s.probe.publicAsnOrg}), which a fixed " +
                    "venue hotspot would not use — consistent with a rogue relaying through a phone.",
                0.4f,
            )
        }
    }

    s.probe.wanHops?.let { if (it >= 2) add(
        "EXTRA_HOPS", Severity.MEDIUM,
        "$it hops to the WAN anchor before leaving the local network, more than a direct uplink; a relay adds hops.",
        0.2f,
    ) }

    s.probe.rttWanJitterMs?.let { if (it >= 40.0f) add(
        "HIGH_JITTER", Severity.LOW,
        "WAN round-trip jitter is high (${"%.0f".format(it)} ms), as seen on bridged or cellular-backed links.",
        0.15f,
    ) }

    ctx.strongestSecuritySeen?.let { prev ->
        if (s.scan.security.strength < prev.strength) add(
            "SEC_DOWNGRADE", Severity.HIGH,
            "This SSID has been seen with stronger security before; it is now ${s.scan.security}, " +
                "weaker than the $prev seen earlier — a classic evil-twin lure.",
            0.4f,
        )
    }

    s.scan.oui()?.let { oui ->
        if (ctx.knownOuis.isNotEmpty() && oui !in ctx.knownOuis) add(
            "NEW_OUI", Severity.MEDIUM,
            "A new vendor OUI ($oui) is advertising this SSID, not seen for it before.",
            0.25f,
        )
    }

    if (s.probe.captivePortal == true) add(
        "CAPTIVE_PORTAL", Severity.LOW,
        "A captive portal intercepted the connectivity check.",
        0.1f,
    )
    if (portal && intercepted) add(
        "PORTAL_INTERCEPT", Severity.LOW,
        "DNS or HTTPS is being intercepted, which is normal while a login page is active. " +
            "Sign in and run the probe again to judge this network.",
        0.1f,
    )

    val clamped = score.coerceIn(0.0f, 1.0f)
    val verdict = when {
        clamped >= ROGUE_AT -> Verdict.ROGUE
        clamped >= SUSPICIOUS_AT -> Verdict.SUSPICIOUS
        else -> Verdict.LEGIT
    }
    return Assessment(verdict, clamped, ev)
}
