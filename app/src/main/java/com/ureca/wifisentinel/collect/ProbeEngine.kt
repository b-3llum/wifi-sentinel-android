package com.ureca.wifisentinel.collect

import android.content.Context
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import com.ureca.wifisentinel.model.ProbeFeatures
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.withContext
import org.json.JSONObject
import java.net.HttpURLConnection
import java.net.Inet4Address
import java.net.URL
import java.security.cert.CertificateException
import java.util.Locale
import javax.net.ssl.HttpsURLConnection
import javax.net.ssl.SSLException
import javax.net.ssl.SSLPeerUnverifiedException

/**
 * Live L3/L7 probe engine. Each measurement is ordinary client traffic; nothing
 * injects frames. Every sub-probe is best-effort: a failed one is left null
 * ("not measured") and never aborts the rest.
 *
 * Everything is tied to the Wi-Fi network. Android keeps mobile data as the default
 * route while a Wi-Fi has no working internet, so unbound probes could silently
 * measure the phone carrier instead.
 *
 * Not available to an unrooted app, so not collected: the gateway's MAC, raw TCP
 * window and option order, IP ID, and the IPv6 RA's M/O flags.
 */
class ProbeEngine(ctx: Context) {

    private val cm = ctx.applicationContext
        .getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager

    data class Config(
        val wanAnchor: String = "1.1.1.1",
        val controlDomain: String = "www.wikipedia.org",
        val pinnedHost: String = "example.com",
    )

    /** The Wi-Fi network this phone has joined, even when it is not the default route. */
    @Suppress("DEPRECATION") // allNetworks: the replacement is callback-only
    fun wifiNetwork(): Network? = cm.allNetworks.firstOrNull { n ->
        cm.getNetworkCapabilities(n)?.let {
            it.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) &&
                it.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
        } == true
    }

    suspend fun collect(net: Network, cfg: Config = Config()): Pair<ProbeFeatures, List<String>> =
        withContext(Dispatchers.IO) {
            val log = mutableListOf<String>()
            val lp = cm.getLinkProperties(net)
            val addresses = lp?.linkAddresses.orEmpty()
            val dnsServers = lp?.dnsServers.orEmpty()
            val gwIp = lp?.routes?.firstOrNull { it.isDefaultRoute && it.gateway is Inet4Address }
                ?.gateway?.hostAddress
            val own = addresses.firstOrNull { it.address is Inet4Address }
            val wifiIsDefault = cm.activeNetwork == net
            val ping = Ping(lp?.interfaceName, wifiIsDefault)
            val local = LocalProbes(net, lp?.interfaceName)
            log += "gateway: ${gwIp ?: "?"} · wifi is default route: $wifiIsDefault"
            log += "dns: ${dnsServers.joinToString { it.hostAddress.orEmpty() }}"

            // ---- Tier 1: local. Timing first, while nothing else is on the air.
            val gwTimes = gwIp?.let { latency(ping, local, it) }
            log += "gateway rtt ${fmt(gwTimes?.rttMs)} ms (${gwTimes?.method ?: "no answer"}) · " +
                "ttl ${gwTimes?.ttl ?: "?"} · slope ${fmt(gwTimes?.slope)} us/kB"

            val peers = own?.let {
                NetMath.adjacentPeers(it.address as Inet4Address, it.prefixLength, gwIp)
            }.orEmpty()
            val peerReply = local.peersReply(peers)?.let { it || peers.any { ip -> ping.echo(ip) != null } }
            log += "neighbours probed: ${peers.size} · replied: ${peerReply ?: "?"}"

            val ports = gwIp?.let { gw ->
                listOf(22, 53, 80).map { async { local.tcp(gw, it).name.lowercase(Locale.ROOT) } }.awaitAll()
            }
            val services = gwIp?.let { local.gatewayServices(it) }
            log += "gateway ports 22/53/80: ${ports?.joinToString("/") ?: "?"}"
            log += "gateway mdns ${services?.mdns} · llmnr ${services?.llmnr} · ssdp ${services?.ssdp}" +
                " ${services?.names.orEmpty()}"

            val v6 = NetMath.ipv6PrefixType(addresses.map { it.address })
            log += "ipv6: $v6"

            val resolver = dnsServers.firstOrNull()
            val control = resolver?.let { local.dnsA(it, cfg.controlDomain) }
            // Sound only once past a login page: a public name must not map to a private address.
            val hijack = control?.addresses?.takeIf { it.isNotEmpty() }?.any(NetMath::isPrivateV4)
            val nx = resolver?.let { local.dnsA(it, "nx-${System.currentTimeMillis()}.invalid") }
            val wildcard = when {
                nx == null -> null
                nx.addresses.isNotEmpty() -> true
                nx.rcode == DnsMessage.NXDOMAIN || nx.rcode == DnsMessage.NOERROR -> false
                else -> null
            }
            log += "dns hijack: $hijack · wildcard: $wildcard"

            // ---- Tier 2: needs internet access.
            val portal = captivePortal(net)
            log += "captive portal: $portal"
            val wan = latency(ping, local, cfg.wanAnchor)
            log += "wan rtt ${fmt(wan.rttMs)} ms (${wan.method ?: "no answer"}) · " +
                "jitter ${fmt(wan.jitterMs)} ms · slope ${fmt(wan.slope)} us/kB"
            val hops = leadingPrivateHops(ping, cfg.wanAnchor)
            log += "private hops: ${hops ?: "?"}"
            val (pub, org) = publicIpAsn(net)
            log += "egress: ${pub ?: "?"} · ${org ?: "?"}"
            val mitm = tlsMitm(net, cfg.pinnedHost)
            log += "tls mitm (${cfg.pinnedHost}): $mitm"

            ProbeFeatures(
                gatewayIp = gwIp,
                gatewayMac = null, // ARP table not readable on unrooted Android
                dhcpDns = dnsServers.mapNotNull { it.hostAddress }.distinct(),
                publicIp = pub,
                publicAsnOrg = org,
                wanHops = hops,
                rttGatewayMs = gwTimes?.rttMs,
                rttWanMs = wan.rttMs,
                rttWanJitterMs = wan.jitterMs,
                dnsHijack = hijack,
                dnsWildcard = wildcard,
                captivePortal = portal,
                tlsMitm = mitm,
                rttGatewayMethod = gwTimes?.method,
                rttWanMethod = wan.method,
                peersProbed = peers.size,
                peerReplied = peerReply,
                gwMdnsReplied = services?.mdns,
                gwLlmnrReplied = services?.llmnr,
                gwSsdpReplied = services?.ssdp,
                gwServiceNames = services?.names.orEmpty(),
                gwPort22 = ports?.get(0),
                gwPort53 = ports?.get(1),
                gwPort80 = ports?.get(2),
                gwTtl = gwTimes?.ttl,
                gwTtlClass = NetMath.ttlClass(gwTimes?.ttl),
                ipv6RaPrefixType = v6,
                gwRttByteSlopeUsPerKb = gwTimes?.slope,
                rttByteSlopeUsPerKb = wan.slope,
            ) to log
        }

    private class Latency(
        val rttMs: Float?, val jitterMs: Float?, val ttl: Int?, val slope: Float?, val method: String?,
    )

    /** Interleaved 64- and 1400-byte pings; falls back to TCP connects if ICMP is ignored. */
    private fun latency(ping: Ping, local: LocalProbes, host: String, n: Int = 5): Latency {
        val small = mutableListOf<Ping.Echo>()
        val large = mutableListOf<Ping.Echo>()
        for (i in 0 until n) {
            ping.echo(host, SMALL)?.let { small += it }
            if (i == 1 && small.isEmpty()) break // two in a row unanswered
            ping.echo(host, LARGE)?.let { large += it }
        }
        if (small.isNotEmpty()) {
            val s = small.map { it.rttMs }
            val rtt = NetMath.median(s)
            return Latency(
                rtt, NetMath.stddev(s), small.first().ttl,
                NetMath.slopeUsPerKb(rtt, NetMath.median(large.map { it.rttMs }), LARGE - SMALL), "icmp",
            )
        }
        val t = (0 until n).mapNotNull { local.tcpRtt(host, 443) }
        return Latency(NetMath.median(t), NetMath.stddev(t), null, null, if (t.isEmpty()) null else "tcp")
    }

    /** Private/CGNAT hops before the first public one, as the macOS collector counts them. */
    private fun leadingPrivateHops(ping: Ping, anchor: String): Int? {
        for (ttl in 1..8) {
            val ip = ping.hop(anchor, ttl) ?: return if (ttl == 1) null else ttl - 1
            if (!NetMath.isPrivateV4(ip)) return ttl - 1
        }
        return 8
    }

    private fun publicIpAsn(net: Network): Pair<String?, String?> = try {
        val c = net.openConnection(URL("https://ipinfo.io/json")) as HttpURLConnection
        c.connectTimeout = 8000; c.readTimeout = 8000
        c.setRequestProperty("User-Agent", "wifi-sentinel")
        val body = try { c.inputStream.bufferedReader().use { it.readText() } } finally { c.disconnect() }
        val j = JSONObject(body)
        j.optString("ip").ifEmpty { null } to j.optString("org").ifEmpty { null }
    } catch (_: Exception) { null to null }

    private fun captivePortal(net: Network): Boolean? = try {
        val c = net.openConnection(URL("http://connectivitycheck.gstatic.com/generate_204")) as HttpURLConnection
        c.connectTimeout = 6000; c.readTimeout = 6000; c.instanceFollowRedirects = false
        try { c.responseCode != 204 } finally { c.disconnect() }
    } catch (_: Exception) { null }

    /** True only for a certificate problem. Other handshake failures prove nothing. */
    private fun tlsMitm(net: Network, host: String): Boolean? = try {
        val c = net.openConnection(URL("https://$host/")) as HttpsURLConnection
        c.connectTimeout = 8000; c.readTimeout = 8000
        try { c.responseCode } finally { c.disconnect() } // forces handshake and validation
        false
    } catch (_: SSLPeerUnverifiedException) {
        true
    } catch (e: SSLException) {
        if (generateSequence<Throwable>(e) { it.cause }.any { it is CertificateException }) true else null
    } catch (_: Exception) {
        null
    }

    private fun fmt(v: Float?) = v?.let { "%.1f".format(Locale.US, it) } ?: "?"

    private companion object {
        const val SMALL = 64
        const val LARGE = 1400
    }
}
