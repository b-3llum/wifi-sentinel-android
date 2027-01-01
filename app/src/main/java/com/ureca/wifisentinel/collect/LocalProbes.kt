package com.ureca.wifisentinel.collect

import android.net.Network
import java.io.IOException
import java.net.ConnectException
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.MulticastSocket
import java.net.NetworkInterface
import java.net.Socket
import java.net.SocketTimeoutException
import kotlin.random.Random
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.coroutineScope

/**
 * Tier 1: probes that stay on the local network, so they also work behind a captive
 * portal. Every socket is bound to the Wi-Fi [network].
 */
class LocalProbes(private val network: Network, private val iface: String?) {

    enum class Port { OPEN, CLOSED, FILTERED }

    data class Services(val mdns: Boolean, val llmnr: Boolean, val ssdp: Boolean, val names: List<String>)

    /** An ordinary TCP connect: accepted, refused (RST), or no usable answer. */
    fun tcp(host: String, port: Int, timeoutMs: Int = 700): Port = try {
        Socket().use { network.bindSocket(it); it.connect(InetSocketAddress(host, port), timeoutMs) }
        Port.OPEN
    } catch (e: ConnectException) {
        if (isRefused(e)) Port.CLOSED else Port.FILTERED
    } catch (_: IOException) {
        Port.FILTERED
    }

    /** Milliseconds for a TCP connect. A refusal is still one full round trip. */
    fun tcpRtt(host: String, port: Int): Float? {
        val s = Socket()
        return try {
            network.bindSocket(s)
            val t0 = System.nanoTime()
            try {
                s.connect(InetSocketAddress(host, port), 1500)
            } catch (e: ConnectException) {
                if (!isRefused(e)) return null
            }
            (System.nanoTime() - t0) / 1_000_000f
        } catch (_: IOException) {
            null
        } finally {
            s.close()
        }
    }

    /**
     * Did a neighbouring address answer? True means clients can reach each other.
     * False is weaker: isolation may be on, or nobody may hold that address.
     */
    suspend fun peersReply(peers: List<String>): Boolean? = coroutineScope {
        if (peers.isEmpty()) return@coroutineScope null
        peers.flatMap { ip -> PEER_PORTS.map { port -> async(Dispatchers.IO) { tcp(ip, port) } } }
            .awaitAll().any { it != Port.FILTERED }
    }

    /** Does the gateway answer service discovery, as a laptop, Pi or phone would? */
    suspend fun gatewayServices(gw: String): Services = coroutineScope {
        val reverse = DnsMessage.reverseName(gw)
        val id = Random.nextInt(1, 0xffff)
        fun q(name: String) = DnsMessage.query(id, name, DnsMessage.TYPE_PTR, recursion = false)

        val mdns = async(Dispatchers.IO) {
            exchange(gw, MDNS_GROUP, 5353, listOf(q("_services._dns-sd._udp.local"), q(reverse)))
        }
        val llmnr = async(Dispatchers.IO) { exchange(gw, LLMNR_GROUP, 5355, listOf(q(reverse))) }
        val ssdp = async(Dispatchers.IO) { exchange(gw, SSDP_GROUP, 1900, listOf(M_SEARCH.toByteArray())) }

        val mdnsReplies = mdns.await().mapNotNull { DnsMessage.parse(it) }
        val llmnrReplies = llmnr.await().mapNotNull { DnsMessage.parse(it) }
        val ssdpReplies = ssdp.await().map { String(it, Charsets.UTF_8) }.filter { it.startsWith("HTTP/1.1") }
        Services(
            mdns = mdnsReplies.isNotEmpty(),
            llmnr = llmnrReplies.isNotEmpty(),
            ssdp = ssdpReplies.isNotEmpty(),
            names = ((mdnsReplies + llmnrReplies).flatMap { it.names } + ssdpReplies.mapNotNull(::serverHeader))
                .distinct().take(8),
        )
    }

    /** Ask the network's own resolver. Null means it did not answer. */
    fun dnsA(server: InetAddress, name: String): DnsMessage.Reply? = try {
        DatagramSocket().use { s ->
            network.bindSocket(s)
            s.soTimeout = 2000
            val id = Random.nextInt(1, 0xffff)
            val q = DnsMessage.query(id, name, DnsMessage.TYPE_A, recursion = true)
            s.send(DatagramPacket(q, q.size, server, 53))
            val p = DatagramPacket(ByteArray(1500), 1500)
            s.receive(p)
            DnsMessage.parse(p.data, p.length)?.takeIf { it.id == id }
        }
    } catch (_: IOException) {
        null
    }

    /** Send to the gateway and to the discovery group; keep only the gateway's replies. */
    private fun exchange(gw: String, group: String, port: Int, messages: List<ByteArray>): List<ByteArray> {
        val replies = mutableListOf<ByteArray>()
        try {
            MulticastSocket(0).use { s ->
                network.bindSocket(s)
                iface?.let { NetworkInterface.getByName(it) }?.let { s.networkInterface = it }
                for (m in messages) for (dest in listOf(gw, group)) {
                    try {
                        s.send(DatagramPacket(m, m.size, InetAddress.getByName(dest), port))
                    } catch (_: IOException) { /* the other destination may still work */ }
                }
                val deadline = System.nanoTime() + 1_200_000_000L
                while (replies.size < 16) {
                    val left = (deadline - System.nanoTime()) / 1_000_000
                    if (left <= 0) break
                    s.soTimeout = left.toInt().coerceAtLeast(1)
                    val p = DatagramPacket(ByteArray(4096), 4096)
                    try {
                        s.receive(p)
                    } catch (_: SocketTimeoutException) {
                        break
                    } catch (_: IOException) {
                        continue // e.g. ICMP port unreachable
                    }
                    if (p.address.hostAddress == gw) replies += p.data.copyOf(p.length)
                }
            }
        } catch (_: IOException) { /* keep what arrived */ }
        return replies
    }

    private fun isRefused(e: ConnectException) =
        generateSequence<Throwable>(e) { it.cause }.any {
            val m = it.message.orEmpty()
            m.contains("ECONNREFUSED") || m.contains("refused", ignoreCase = true)
        }

    private fun serverHeader(reply: String): String? = reply.lineSequence()
        .firstOrNull { it.startsWith("SERVER:", ignoreCase = true) }
        ?.substringAfter(':')?.trim()?.ifEmpty { null }

    private companion object {
        val PEER_PORTS = listOf(80, 445, 5353)
        const val MDNS_GROUP = "224.0.0.251"
        const val LLMNR_GROUP = "224.0.0.252"
        const val SSDP_GROUP = "239.255.255.250"
        const val M_SEARCH = "M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\n" +
            "MAN: \"ssdp:discover\"\r\nMX: 1\r\nST: ssdp:all\r\n\r\n"
    }
}
