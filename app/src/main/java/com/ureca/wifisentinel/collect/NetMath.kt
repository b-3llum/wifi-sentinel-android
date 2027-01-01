package com.ureca.wifisentinel.collect

import java.net.Inet4Address
import java.net.Inet6Address
import java.net.InetAddress
import kotlin.math.sqrt

/** Pure helpers for the probe engine. No Android imports, so they run in unit tests. */
object NetMath {

    fun median(xs: List<Float>): Float? = when {
        xs.isEmpty() -> null
        xs.size % 2 == 1 -> xs.sorted()[xs.size / 2]
        else -> xs.sorted().let { (it[it.size / 2 - 1] + it[it.size / 2]) / 2f }
    }

    /** Population standard deviation, the same definition macOS `ping` prints. */
    fun stddev(xs: List<Float>): Float? {
        if (xs.size < 2) return null
        val m = xs.average()
        return sqrt(xs.sumOf { (it - m) * (it - m) } / xs.size).toFloat()
    }

    /** Microseconds of extra round-trip time per extra 1000 bytes. */
    fun slopeUsPerKb(smallMs: Float?, largeMs: Float?, extraBytes: Int): Float? =
        if (smallMs == null || largeMs == null) null
        else (largeMs - smallMs) * 1000f / extraBytes * 1000f

    /** Initial TTL the sender most likely used: 64, 128 or 255 (32 for very old stacks). */
    fun ttlClass(ttl: Int?): Int? = when (ttl) {
        null -> null
        in 1..32 -> 32
        in 33..64 -> 64
        in 65..128 -> 128
        in 129..255 -> 255
        else -> null
    }

    /** RFC1918, CGNAT, loopback, link-local or unspecified IPv4. */
    fun isPrivateV4(ip: String): Boolean {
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

    /** own-1 and own+1, without the gateway and the subnet's network/broadcast addresses. */
    fun adjacentPeers(own: Inet4Address, prefix: Int, gateway: String?): List<String> {
        if (prefix !in 1..30) return emptyList()
        val ip = toLong(own)
        val mask = (0xffffffffL shl (32 - prefix)) and 0xffffffffL
        val network = ip and mask
        val broadcast = network or (mask xor 0xffffffffL)
        return listOf(ip - 1, ip + 1)
            .filter { it > network && it < broadcast }
            .map(::toDotted)
            .filter { it != gateway }
    }

    /**
     * What the router's IPv6 advertisement gave this client. An unrooted app cannot
     * send a Router Solicitation, but Android does on every join, and the addresses
     * it configured show which prefix came back.
     */
    fun ipv6PrefixType(addresses: List<InetAddress>): String {
        val v6 = addresses.filterIsInstance<Inet6Address>()
        val ula = v6.any { (it.address[0].toInt() and 0xfe) == 0xfc }
        val global = v6.any { (it.address[0].toInt() and 0xe0) == 0x20 }
        return when {
            global && ula -> "global_and_ula"
            global -> "global"
            ula -> "ula"
            v6.isNotEmpty() -> "link_local_only"
            else -> "none"
        }
    }

    private fun toLong(a: Inet4Address): Long =
        a.address.fold(0L) { acc, b -> (acc shl 8) or (b.toLong() and 0xff) }

    private fun toDotted(v: Long): String =
        listOf(24, 16, 8, 0).joinToString(".") { ((v shr it) and 0xff).toString() }
}
