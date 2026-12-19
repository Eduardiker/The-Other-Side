package com.eduardiker.theotherside

import com.eduardiker.theotherside.model.MacSource
import com.eduardiker.theotherside.network.InMemoryOuiCacheStore
import com.eduardiker.theotherside.network.MacOuiLookup
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class MacOuiLookupTest {

    @Test
    fun normalizeFormats() {
        assertEquals("00:1A:1E:44:21:0A" to "00:1A:1E", MacOuiLookup.normalizeMac("00:1a:1e:44:21:0a"))
        assertEquals("00:1A:1E:44:21:0A" to "00:1A:1E", MacOuiLookup.normalizeMac("00-1A-1E-44-21-0A"))
        assertEquals("00:1A:1E:44:21:0A" to "00:1A:1E", MacOuiLookup.normalizeMac("001a.1e44.210a"))
        assertEquals("00:1A:1E:00:00:00" to "00:1A:1E", MacOuiLookup.normalizeMac("00:1A:1E"))
        assertEquals(null, MacOuiLookup.normalizeMac("not-a-mac"))
    }

    @Test
    fun lookupBuiltinSpecialAndLaa() {
        val cache = InMemoryOuiCacheStore()
        cache.put("AA:BB:CC", "Switch Lab S.L.")
        val svc = MacOuiLookup(
            builtinOui = mapOf("00:1A:1E" to "Aruba, a Hewlett Packard Enterprise Company"),
            cacheStore = cache
        )

        val aruba = svc.lookupOffline("001a.1e11.2233")
        assertTrue(aruba.isValid)
        assertEquals(MacSource.BUILTIN, aruba.source)
        assertTrue(aruba.vendor.contains("Aruba"))

        val cached = svc.lookupOffline("aa-bb-cc-01-02-03")
        assertEquals(MacSource.CACHE, cached.source)
        assertEquals("Switch Lab S.L.", cached.vendor)

        val lldp = svc.lookupOffline("01:80:C2:00:00:0E")
        assertEquals(MacSource.SPECIAL, lldp.source)
        assertTrue(lldp.isMulticast)

        val laa = svc.lookupOffline("02:11:22:33:44:55")
        assertTrue(laa.isLocallyAdministered)
        assertFalse(laa.isMulticast)
    }

    @Test
    fun extractMacCandidatesFromSwitchCliOutput() {
        val cliDump = """
            20    001a.1e44.210a    DYNAMIC     Gi1/0/12
            20    04:18:d6:aa:bb:cc DYNAMIC     Gi1/0/14
        """.trimIndent()
        val macs = MacOuiLookup.extractMacCandidates(cliDump)
        assertEquals(listOf("001a.1e44.210a", "04:18:d6:aa:bb:cc"), macs)
    }
}
