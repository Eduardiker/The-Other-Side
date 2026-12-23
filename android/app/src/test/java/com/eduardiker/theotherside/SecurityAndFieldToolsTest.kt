package com.eduardiker.theotherside

import com.eduardiker.theotherside.model.RiskLevel
import com.eduardiker.theotherside.network.FieldTools
import com.eduardiker.theotherside.network.SecurityAuditor
import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class SecurityAndFieldToolsTest {

    @Test
    fun extractIpTargetsSupportsCidrRangeAndNumericSort() {
        val ips = SecurityAuditor.extractIpTargets("192.168.202.111, 192.168.202.9, 192.168.202.1-3, 192.168.202.18")
        assertEquals(
            listOf(
                "192.168.202.1",
                "192.168.202.2",
                "192.168.202.3",
                "192.168.202.9",
                "192.168.202.18",
                "192.168.202.111"
            ),
            ips
        )
        val cidr = SecurityAuditor.extractIpTargets("10.0.0.0/30")
        assertEquals(listOf("10.0.0.1", "10.0.0.2"), cidr)
    }

    @Test
    fun parseNbstatResponseExtractsNameDomainAndMac() {
        val header = byteArrayOf(0x81.toByte(), 0, 0x84.toByte(), 0, 0, 0, 0, 1, 0, 0, 0, 0)
        val qname = byteArrayOf(0x20) + "CKAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".toByteArray(Charsets.US_ASCII) + byteArrayOf(0)
        val rrMeta = byteArrayOf(0, 0x21, 0, 1, 0, 0, 0, 0, 0, 0x2b)
        val hostEntry = "SRV-AD01".padEnd(15, ' ').toByteArray(Charsets.US_ASCII) + byteArrayOf(0x00, 0x04, 0x00)
        val domEntry = "CORP".padEnd(15, ' ').toByteArray(Charsets.US_ASCII) + byteArrayOf(0x00, 0x84.toByte(), 0x00)
        val macBytes = byteArrayOf(0x00, 0x1A, 0x1E, 0x44, 0x21, 0x0A)
        val pkt = header + qname + rrMeta + byteArrayOf(2) + hostEntry + domEntry + macBytes

        val info = SecurityAuditor.parseNbstatResponse(pkt)
        assertEquals("SRV-AD01", info.name)
        assertEquals("CORP", info.domain)
        assertEquals("00:1A:1E:44:21:0A", info.mac)
    }

    @Test
    fun deviceClassificationIdentifiesMikrotikAvAndPrinters() {
        assertEquals("Router/SW MikroTik", SecurityAuditor.classifyDevice("Routerboard.com (MikroTik)", listOf(23, 8291), null, null))
        assertEquals("Equipo AV / Audio", SecurityAuditor.classifyDevice("D&M Holdings Inc.", listOf(23, 80), null, null))
        assertEquals("Impresora", SecurityAuditor.classifyDevice("HP Inc.", listOf(9100), null, null))
        assertEquals("Servidor Windows", SecurityAuditor.classifyDevice("Dell", listOf(135, 445, 3389), null, "SRV01"))
    }

    @Test
    fun cidrCalculatorComputesWildcardAndSplits() {
        val res = FieldTools.calculateSubnet("192.168.10.45/26", splitPrefix = 28)
        assertEquals("192.168.10.0/26", res.cidr)
        assertEquals("192.168.10.0", res.network)
        assertEquals("192.168.10.63", res.broadcast)
        assertEquals("255.255.255.192", res.netmask)
        assertEquals("0.0.0.63", res.wildcard)
        assertEquals("192.168.10.1", res.firstUsable)
        assertEquals("192.168.10.62", res.lastUsable)
        assertEquals(62L, res.usableHosts)
        assertEquals(4, res.subnets.size)
        assertEquals("192.168.10.0/28", res.subnets[0].cidr)
    }

    @Test
    fun wolMagicPacketHas102BytesStructure() {
        val pkt = FieldTools.buildMagicPacket("AA:BB:CC:DD:EE:FF")
        assertEquals(102, pkt.size)
        assertTrue(pkt.slice(0 until 6).all { it == 0xFF.toByte() })
        assertEquals(0xAA.toByte(), pkt[6])
        assertEquals(0xFF.toByte(), pkt[101])
    }

    @Test
    fun pathMtuBinarySearchDetectsPppoeAndVpn() = runTest {
        val res = FieldTools.discoverPathMtu("127.0.0.1", maxMtu = 1500) { _, payload -> payload <= 1464 }
        assertEquals(1492, res.pathMtu)
        assertEquals(1452, res.recommendedMss)
        assertTrue(res.diagnosis.contains("PPPoE"))

        val vpn = FieldTools.discoverPathMtu("127.0.0.1", maxMtu = 1500) { _, payload -> payload <= 1352 }
        assertEquals(1380, vpn.pathMtu)
        assertEquals(1340, vpn.recommendedMss)
        assertTrue(vpn.isWarning)
    }

    @Test
    fun computeRiskScoresCorrectly() {
        val (level, score) = SecurityAuditor.computeRisk(emptyList())
        assertEquals(RiskLevel.OK, level)
        assertEquals(0, score)
    }
}
