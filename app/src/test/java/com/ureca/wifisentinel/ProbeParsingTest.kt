package com.ureca.wifisentinel

import com.ureca.wifisentinel.collect.DnsMessage
import com.ureca.wifisentinel.collect.NetMath
import com.ureca.wifisentinel.collect.Ping
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test
import java.net.Inet4Address
import java.net.InetAddress

class ProbeParsingTest {
    private fun ip(s: String) = InetAddress.getByName(s)
    private fun peers(own: String, prefix: Int, gw: String) =
        NetMath.adjacentPeers(ip(own) as Inet4Address, prefix, gw)

    @Test fun peersSkipGatewayAndSubnetEdges() {
        assertEquals(listOf("192.168.50.19", "192.168.50.21"), peers("192.168.50.20", 24, "192.168.50.1"))
        assertEquals(listOf("192.168.50.3"), peers("192.168.50.2", 24, "192.168.50.1"))
        assertEquals(listOf("10.0.0.253"), peers("10.0.0.254", 24, "10.0.0.1"))
        assertEquals(listOf("10.0.0.255", "10.0.1.1"), peers("10.0.1.0", 16, "10.0.0.1"))
        assertEquals(emptyList<String>(), peers("10.0.0.1", 32, "10.0.0.2"))
    }

    @Test fun ttlClassRoundsUpToTheInitialValue() {
        assertEquals(listOf(64, 64, 128, 255, null), listOf(64, 57, 127, 254, null).map(NetMath::ttlClass))
    }

    @Test fun slopeIsMicrosecondsPerKilobyte() {
        assertEquals(1000f, NetMath.slopeUsPerKb(2f, 3.336f, 1336)!!, 0.5f)
        assertNull(NetMath.slopeUsPerKb(2f, null, 1336))
    }

    @Test fun ipv6PrefixTypes() {
        fun t(vararg a: String) = NetMath.ipv6PrefixType(a.map(::ip))
        assertEquals("none", t("192.168.1.5"))
        assertEquals("link_local_only", t("fe80::1"))
        assertEquals("ula", t("fe80::1", "fd00::5"))
        assertEquals("global", t("2001:db8::5"))
        assertEquals("global_and_ula", t("2001:db8::5", "fd00::5"))
    }

    @Test fun pingOutput() {
        val ok = "PING 192.168.1.1 (192.168.1.1) 56(84) bytes of data.\n" +
            "64 bytes from 192.168.1.1: icmp_seq=1 ttl=64 time=3.21 ms\n"
        assertEquals(Ping.Echo(3.21f, 64), Ping.parseEcho(ok))
        assertEquals("192.168.1.1", Ping.parseFrom(ok))
        val exceeded = "PING 1.1.1.1 (1.1.1.1) 56(84) bytes of data.\nFrom 10.0.0.1 icmp_seq=1 Time to live exceeded\n"
        assertEquals("10.0.0.1", Ping.parseFrom(exceeded))
        assertNull(Ping.parseEcho(exceeded))
        assertNull(Ping.parseFrom("From 10.0.0.5 icmp_seq=1 Destination Host Unreachable\n"))
    }

    private fun hex(s: String) = s.replace(" ", "").chunked(2).map { it.toInt(16).toByte() }.toByteArray()

    @Test fun dnsQueryBytes() {
        assertEquals(
            hex("1234 0100 0001 0000 0000 0000 01 61 02 6263 00 0001 0001").toList(),
            DnsMessage.query(0x1234, "a.bc", DnsMessage.TYPE_A, recursion = true).toList(),
        )
        assertEquals("1.50.168.192.in-addr.arpa", DnsMessage.reverseName("192.168.50.1"))
    }

    @Test fun dnsReplies() {
        val a = hex("1234 8180 0001 0001 0000 0000 0161 00 0001 0001 c00c 0001 0001 0000003c 0004 c0a83201")
        assertEquals(DnsMessage.Reply(0x1234, 0, listOf("192.168.50.1"), emptyList()), DnsMessage.parse(a))
        val nx = hex("1234 8183 0001 0000 0000 0000 0161 00 0001 0001")
        assertEquals(DnsMessage.NXDOMAIN, DnsMessage.parse(nx)!!.rcode)
        // PTR to "kali.<pointer to name at 12>"
        val ptr = hex("0001 8400 0000 0001 0000 0000 056c6f63616c 00 000c 0001 0000000a 0007 046b616c69 c00c")
        assertEquals(listOf("kali.local"), DnsMessage.parse(ptr)!!.names)
    }

    @Test fun malformedDnsIsRejected() {
        assertNull(DnsMessage.parse(hex("1234 81")))
        assertNull(DnsMessage.parse(hex("1234 8180 0000 0001 0000 0000 c00c 0001 0001 00000000 0004 01020304"))) // self-pointer
        assertNull(DnsMessage.parse(DnsMessage.query(1, "a", 1, true))) // a query
    }
}
