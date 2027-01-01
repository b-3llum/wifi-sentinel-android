package com.ureca.wifisentinel.collect

import java.util.concurrent.TimeUnit

/**
 * ICMP through the system `ping` tool, which works without root. It also prints the
 * reply's TTL and accepts a payload size and an outgoing TTL, which is what the
 * gateway fingerprint, packet-size slope and hop count need.
 */
class Ping(private val iface: String?, private val wifiIsDefault: Boolean) {

    data class Echo(val rttMs: Float, val ttl: Int)

    /** One echo of [icmpBytes] bytes (8 of them are the ICMP header), or null if unanswered. */
    fun echo(host: String, icmpBytes: Int = 64): Echo? =
        run("-s", "${icmpBytes - 8}", host)?.let(::parseEcho)

    /** Address of the router [ttl] hops away, or the host itself once it is reached. */
    fun hop(host: String, ttl: Int): String? = run("-t", "$ttl", host)?.let(::parseFrom)

    private fun run(vararg args: String): String? {
        // Name the Wi-Fi interface so mobile data cannot carry the ping. Older kernels
        // refuse that without root; then only ping if Wi-Fi is the default route anyway.
        if (iface != null) {
            val out = exec(listOf("-I", iface) + args)
            if (out != null && (parseFrom(out) != null || !wifiIsDefault)) return out
        }
        return if (wifiIsDefault) exec(args.toList()) else null
    }

    private fun exec(args: List<String>): String? = try {
        val p = ProcessBuilder(listOf("ping", "-n", "-c", "1", "-W", "1") + args)
            .redirectErrorStream(true).start()
        if (!p.waitFor(3, TimeUnit.SECONDS)) p.destroy()
        p.inputStream.bufferedReader().use { it.readText() }
    } catch (_: java.io.IOException) {
        null
    }

    companion object {
        private val ECHO = Regex("""ttl=(\d+).*?time=([\d.]+) ms""")
        private val FROM = Regex("""(?m)^(?:\d+ bytes from|From) (\d+\.\d+\.\d+\.\d+)(.*)$""")

        fun parseEcho(out: String): Echo? = ECHO.find(out)?.let {
            Echo(it.groupValues[2].toFloat(), it.groupValues[1].toInt())
        }

        /** Who answered: the target, or a router reporting that the TTL ran out. */
        fun parseFrom(out: String): String? = FROM.find(out)
            ?.takeIf { it.value.contains("ttl=") || it.groupValues[2].contains("Time to live exceeded") }
            ?.groupValues?.get(1)
    }
}
