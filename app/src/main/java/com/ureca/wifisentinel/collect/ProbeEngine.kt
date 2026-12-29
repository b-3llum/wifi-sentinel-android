package com.ureca.wifisentinel.collect

import android.content.Context
import android.net.ConnectivityManager
import android.net.wifi.WifiManager
import com.ureca.wifisentinel.model.ProbeFeatures
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import org.json.JSONObject
import java.io.BufferedReader
import java.net.HttpURLConnection
import java.net.InetAddress
import java.net.Socket
import java.net.URL
import javax.net.ssl.HttpsURLConnection
import kotlin.math.sqrt

/**
 * Live L3/L7 probe engine — the Android counterpart to the Rust `probes.rs`.
 * Each measurement is ordinary client traffic (DNS, a TCP connect, an HTTPS
 * fetch); nothing injects frames. Every sub-probe is best-effort and isolated,
 * so one failure never aborts the rest.
 *
 * Android constraints worth noting for the thesis:
 *  - `wan_hops` (leading private/CGNAT hops) needs traceroute, which an
 *    unrooted app cannot do without a VpnService TUN. Left null here for
 *    schema parity; the macOS collector fills it.
 *  - BSSID/RSSI need ACCESS_FINE_LOCATION and location services on.
 */
class ProbeEngine(private val ctx: Context) {

    data class Config(
        val wanAnchor: String = "1.1.1.1",
        val controlDomain: String = "www.wikipedia.org",
        val pinnedHost: String = "example.com",
    )

    suspend fun collect(cfg: Config = Config()): Pair<ProbeFeatures, List<String>> =
        withContext(Dispatchers.IO) {
            val log = mutableListOf<String>()

            val (gwIp, dns) = gatewayAndDns()
            log += "gateway: ${gwIp ?: "?"}"
            log += "dns: ${dns.joinToString()}"

            val rttGw = gwIp?.let { median(pingTimes(it, 443)) }
            val wanTimes = pingTimes(cfg.wanAnchor, 443)
            val rttWan = median(wanTimes)
            val jitter = stddev(wanTimes)
            log += "rtt gw ${fmt(rttGw)} ms · wan ${fmt(rttWan)} ms · jitter ${fmt(jitter)} ms"

            val (pub, org) = publicIpAsn()
            log += "egress: ${pub ?: "?"} · ${org ?: "?"}"

            val hijack = dnsHijack(cfg.controlDomain)
            val wildcard = dnsWildcard()
            log += "dns hijack: $hijack · wildcard: $wildcard"

            val portal = captivePortal()
            log += "captive portal: $portal"

            val mitm = tlsMitm(cfg.pinnedHost)
            log += "tls mitm (${cfg.pinnedHost}): $mitm"

            val f = ProbeFeatures(
                gatewayIp = gwIp,
                gatewayMac = null, // ARP table not readable on unrooted Android
                dhcpDns = dns,
                publicIp = pub,
                publicAsnOrg = org,
                wanHops = null,
                rttGatewayMs = rttGw,
                rttWanMs = rttWan,
                rttWanJitterMs = jitter,
                dnsHijack = hijack,
                dnsWildcard = wildcard,
                captivePortal = portal,
                tlsMitm = mitm,
            )
            f to log
        }

    @Suppress("DEPRECATION")
    private fun gatewayAndDns(): Pair<String?, List<String>> {
        val cm = ctx.getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager
        val lp = cm.activeNetwork?.let { cm.getLinkProperties(it) }
        val dns = lp?.dnsServers?.mapNotNull { it.hostAddress }?.distinct().orEmpty()
        val gw = lp?.routes?.firstOrNull { it.isDefaultRoute }?.gateway?.hostAddress
            ?: run {
                val wifi = ctx.getSystemService(Context.WIFI_SERVICE) as WifiManager
                intToIp(wifi.dhcpInfo.gateway)
            }
        return gw to dns
    }

    private fun intToIp(v: Int): String? =
        if (v == 0) null else "${v and 0xff}.${v shr 8 and 0xff}.${v shr 16 and 0xff}.${v shr 24 and 0xff}"

    /** TCP connect times (ms) as a latency proxy that works without ICMP perms. */
    private fun pingTimes(host: String, port: Int, n: Int = 5): List<Float> =
        (0 until n).mapNotNull {
            try {
                val t0 = System.nanoTime()
                Socket().use { it.connect(java.net.InetSocketAddress(host, port), 1500) }
                (System.nanoTime() - t0) / 1_000_000f
            } catch (_: Exception) { null }
        }

    private fun median(xs: List<Float>): Float? =
        if (xs.isEmpty()) null else xs.sorted()[xs.size / 2]

    private fun stddev(xs: List<Float>): Float? {
        if (xs.size < 2) return null
        val m = xs.average().toFloat()
        return sqrt(xs.map { (it - m) * (it - m) }.sum() / (xs.size - 1))
    }

    private fun fmt(v: Float?) = v?.let { "%.1f".format(it) } ?: "?"

    private fun isPrivate(ip: String): Boolean {
        val o = ip.split(".").mapNotNull { it.toIntOrNull() }
        if (o.size != 4) return false
        return when {
            o[0] == 10 || o[0] == 127 || o[0] == 0 -> true
            o[0] == 169 && o[1] == 254 -> true
            o[0] == 192 && o[1] == 168 -> true
            o[0] == 172 && o[1] in 16..31 -> true
            o[0] == 100 && o[1] in 64..127 -> true
            else -> false
        }
    }

    private fun publicIpAsn(): Pair<String?, String?> = try {
        val body = httpGet(URL("https://ipinfo.io/json"), 8000)
        val j = JSONObject(body)
        j.optString("ip").ifEmpty { null } to j.optString("org").ifEmpty { null }
    } catch (_: Exception) { null to null }

    /** Sound: a public hostname resolving to a private/bogon address is tampering. */
    private fun dnsHijack(domain: String): Boolean? = try {
        val local = InetAddress.getAllByName(domain).mapNotNull { it.hostAddress }
        if (local.isEmpty()) null else local.any { isPrivate(it) }
    } catch (_: Exception) { null }

    /** Sound: a name under reserved .invalid must never resolve. */
    private fun dnsWildcard(): Boolean? = try {
        InetAddress.getAllByName("nx-${System.currentTimeMillis()}.invalid")
        true // resolved → fabricated answer
    } catch (_: java.net.UnknownHostException) {
        false
    } catch (_: Exception) {
        null
    }

    private fun captivePortal(): Boolean? = try {
        val c = (URL("http://connectivitycheck.gstatic.com/generate_204").openConnection() as HttpURLConnection)
        c.connectTimeout = 6000; c.readTimeout = 6000; c.instanceFollowRedirects = false
        val code = c.responseCode
        c.disconnect()
        code != 204
    } catch (_: Exception) { null }

    /** curl exit-60 equivalent: a cert that fails public-root validation = MITM. */
    private fun tlsMitm(host: String): Boolean? = try {
        val c = (URL("https://$host/").openConnection() as HttpsURLConnection)
        c.connectTimeout = 8000; c.readTimeout = 8000
        c.connect()
        c.serverCertificates // forces the handshake/validation
        c.disconnect()
        false
    } catch (_: javax.net.ssl.SSLHandshakeException) {
        true
    } catch (_: java.security.cert.CertificateException) {
        true
    } catch (_: Exception) {
        null
    }

    private fun httpGet(url: URL, timeoutMs: Int): String {
        val c = (url.openConnection() as HttpURLConnection)
        c.connectTimeout = timeoutMs; c.readTimeout = timeoutMs
        c.setRequestProperty("User-Agent", "wifi-sentinel")
        return try {
            c.inputStream.bufferedReader().use(BufferedReader::readText)
        } finally {
            c.disconnect()
        }
    }
}
