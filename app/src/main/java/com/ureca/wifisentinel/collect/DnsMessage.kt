package com.ureca.wifisentinel.collect

import java.io.ByteArrayOutputStream

/**
 * Just enough DNS wire format for the probes. The same format carries plain DNS,
 * mDNS and LLMNR. Asking the network's resolver directly (rather than through
 * `InetAddress`) lets us tell NXDOMAIN from a timeout, and is not diverted by the
 * phone's Private DNS setting.
 */
object DnsMessage {
    const val TYPE_A = 1
    const val TYPE_PTR = 12
    const val NOERROR = 0
    const val NXDOMAIN = 3

    data class Reply(val id: Int, val rcode: Int, val addresses: List<String>, val names: List<String>)

    fun query(id: Int, name: String, type: Int, recursion: Boolean): ByteArray {
        val out = ByteArrayOutputStream()
        fun u16(v: Int) { out.write(v shr 8 and 0xff); out.write(v and 0xff) }
        u16(id)
        u16(if (recursion) 0x0100 else 0)
        u16(1); u16(0); u16(0); u16(0)
        for (label in name.trimEnd('.').split('.')) {
            val b = label.toByteArray(Charsets.UTF_8)
            require(b.size in 1..63) { "bad DNS label" }
            out.write(b.size); out.write(b)
        }
        out.write(0)
        u16(type); u16(1)
        return out.toByteArray()
    }

    /** "192.168.50.1" -> "1.50.168.192.in-addr.arpa" */
    fun reverseName(ipv4: String): String =
        ipv4.split('.').reversed().joinToString(".") + ".in-addr.arpa"

    /** Null when the bytes are not a well-formed DNS response. */
    fun parse(buf: ByteArray, len: Int = buf.size): Reply? = try {
        Parser(buf, len).reply()
    } catch (_: IndexOutOfBoundsException) {
        null
    }

    private class Parser(private val b: ByteArray, private val len: Int) {
        private var pos = 0

        private fun u8(at: Int): Int {
            if (at >= len) throw IndexOutOfBoundsException()
            return b[at].toInt() and 0xff
        }
        private fun u16(): Int { val v = (u8(pos) shl 8) or u8(pos + 1); pos += 2; return v }

        private fun name(): String {
            val labels = mutableListOf<String>()
            var p = pos
            var after = -1
            var jumps = 0
            while (true) {
                val n = u8(p)
                when {
                    n == 0 -> { if (after < 0) after = p + 1; break }
                    n and 0xc0 == 0xc0 -> {
                        if (after < 0) after = p + 2
                        if (++jumps > 20) throw IndexOutOfBoundsException()
                        p = ((n and 0x3f) shl 8) or u8(p + 1)
                    }
                    else -> {
                        u8(p + n) // bounds check
                        labels += String(b, p + 1, n, Charsets.UTF_8)
                        p += n + 1
                    }
                }
            }
            pos = after
            return labels.joinToString(".")
        }

        fun reply(): Reply? {
            val id = u16()
            val flags = u16()
            if (flags and 0x8000 == 0) return null // a query, not a response
            val questions = u16()
            val answers = u16()
            pos += 4
            repeat(questions) { name(); pos += 4 }
            val addresses = mutableListOf<String>()
            val names = mutableListOf<String>()
            repeat(answers) {
                name()
                val type = u16()
                pos += 6 // class + TTL
                val size = u16()
                val end = pos + size
                if (size > 0) u8(end - 1) // bounds check
                if (type == TYPE_A && size == 4) addresses += (0..3).joinToString(".") { u8(pos + it).toString() }
                if (type == TYPE_PTR) names += name()
                pos = end
            }
            return Reply(id, flags and 0xf, addresses, names)
        }
    }
}
