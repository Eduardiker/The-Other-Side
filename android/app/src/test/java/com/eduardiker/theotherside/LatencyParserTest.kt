package com.eduardiker.theotherside

import com.eduardiker.theotherside.network.LatencyEngine
import com.eduardiker.theotherside.network.LinkInspector
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class LatencyParserTest {

    @Test
    fun parseAndroidPingOutput() {
        val sample = "64 bytes from 1.1.1.1: icmp_seq=1 ttl=57 time=14.6 ms"
        val res = LatencyEngine.parsePingOutput(sample)
        assertTrue(res.success)
        assertEquals(14.6, res.rttMs ?: 0.0, 0.01)
        assertEquals(57, res.ttl)
        assertEquals("1.1.1.1", res.responderIp)
    }

    @Test(expected = IllegalArgumentException::class)
    fun sanitizeRejectsShellInjection() {
        LatencyEngine.sanitizeTarget("1.1.1.1; id")
    }

    @Test
    fun computeNetworkCidrCorrectly() {
        assertEquals("192.168.10.0/24", LinkInspector.computeNetworkCidr("192.168.10.42", 24))
        assertEquals("10.20.0.0/16", LinkInspector.computeNetworkCidr("10.20.5.99", 16))
    }
}
