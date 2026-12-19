package com.eduardiker.theotherside

import com.eduardiker.theotherside.model.NextHopType
import com.eduardiker.theotherside.network.MacOuiLookup
import com.eduardiker.theotherside.network.SnmpL2Tracer
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.util.concurrent.atomic.AtomicBoolean

class SnmpL2TracerTest {

    private class MockSwitchAgent(
        private val bindIp: String,
        port: Int,
        private val mib: Map<String, Any>,
        private val community: String = "public"
    ) {
        val socket = DatagramSocket(port, InetAddress.getByName(bindIp))
        private val running = AtomicBoolean(true)
        private val sortedOids = mib.keys.sortedWith(compareBy<String> { oidToComparable(it) })
        private val thread = Thread {
            val buf = ByteArray(2048)
            while (running.get()) {
                try {
                    val pkt = DatagramPacket(buf, buf.size)
                    socket.receive(pkt)
                    handle(pkt.data.copyOf(pkt.length), pkt.address, pkt.port)
                } catch (_: Exception) {
                    if (!running.get()) break
                }
            }
        }

        fun start() = thread.start()
        fun stop() {
            running.set(false)
            socket.close()
        }

        private fun oidToComparable(oid: String): String =
            oid.split(".").joinToString(".") { it.padStart(6, '0') }

        private fun encodeVal(v: Any): ByteArray = when (v) {
            is Int -> SnmpL2Tracer.encodeInt(v)
            is ByteArray -> SnmpL2Tracer.encodeOctetString(v)
            is String -> SnmpL2Tracer.encodeOctetString(v)
            else -> SnmpL2Tracer.encodeTlv(SnmpL2Tracer.TAG_NULL, byteArrayOf())
        }

        private fun handle(data: ByteArray, addr: InetAddress, port: Int) {
            val root = SnmpL2Tracer.decodeTlv(data, 0)
            val ver = SnmpL2Tracer.decodeTlv(root.value, 0)
            val comm = SnmpL2Tracer.decodeTlv(root.value, ver.nextOffset)
            if (comm.value.toString(Charsets.UTF_8) != community) return

            val pdu = SnmpL2Tracer.decodeTlv(root.value, comm.nextOffset)
            val reqTlv = SnmpL2Tracer.decodeTlv(pdu.value, 0)
            val errTlv = SnmpL2Tracer.decodeTlv(pdu.value, reqTlv.nextOffset)
            val errIdxTlv = SnmpL2Tracer.decodeTlv(pdu.value, errTlv.nextOffset)
            val vbList = SnmpL2Tracer.decodeTlv(pdu.value, errIdxTlv.nextOffset)

            var reqId = 0
            for (b in reqTlv.value) reqId = (reqId shl 8) or (b.toInt() and 0xFF)

            val respVbs = mutableListOf<Pair<String, ByteArray>>()
            var vp = 0
            while (vp < vbList.value.size) {
                val vb = SnmpL2Tracer.decodeTlv(vbList.value, vp)
                vp = vb.nextOffset
                val oidTlv = SnmpL2Tracer.decodeTlv(vb.value, 0)
                val reqOid = SnmpL2Tracer.decodeOid(oidTlv.value)

                if (pdu.tag == SnmpL2Tracer.PDU_GET_REQUEST) {
                    val found = mib[reqOid]
                    if (found != null) {
                        respVbs.add(reqOid to encodeVal(found))
                    } else {
                        respVbs.add(reqOid to SnmpL2Tracer.encodeTlv(0x80, byteArrayOf()))
                    }
                } else if (pdu.tag == SnmpL2Tracer.PDU_GET_NEXT_REQUEST) {
                    val reqKey = oidToComparable(reqOid)
                    val nxt = sortedOids.firstOrNull { oidToComparable(it) > reqKey }
                    if (nxt != null) {
                        respVbs.add(nxt to encodeVal(mib[nxt]!!))
                    } else {
                        respVbs.add(reqOid to SnmpL2Tracer.encodeTlv(0x82, byteArrayOf()))
                    }
                }
            }

            val respPkt = SnmpL2Tracer.encodeSnmpPacket(
                community = community,
                pduType = SnmpL2Tracer.PDU_GET_RESPONSE,
                requestId = reqId,
                varbinds = respVbs
            )
            socket.send(DatagramPacket(respPkt, respPkt.size, addr, port))
        }
    }

    @Test
    fun traceTwoSwitchesOverRealUdpLoopback() = runBlocking {
        val targetMac = "00:40:8C:10:20:30"
        val macDec = "0.64.140.16.32.48"

        val sw1Mib = mapOf<String, Any>(
            SnmpL2Tracer.OID_SYS_NAME to "SW-CORE-01",
            SnmpL2Tracer.OID_SYS_DESCR to "Cisco Catalyst 9300",
            "${SnmpL2Tracer.OID_IF_NAME}.48" to "Gi1/0/48",
            "${SnmpL2Tracer.OID_IF_OPER_STATUS}.48" to 1,
            "${SnmpL2Tracer.OID_IF_HIGH_SPEED}.48" to 10000,
            "${SnmpL2Tracer.OID_IF_IN_ERRORS}.48" to 0,
            "${SnmpL2Tracer.OID_IF_OUT_ERRORS}.48" to 0,
            "${SnmpL2Tracer.OID_DOT1D_BASE_PORT_IFINDEX}.48" to 48,
            "${SnmpL2Tracer.OID_DOT1Q_TP_FDB_PORT}.20.$macDec" to 48,
            "${SnmpL2Tracer.OID_LLDP_LOC_PORT_ID}.48" to "Gi1/0/48",
            "${SnmpL2Tracer.OID_LLDP_REM_SYS_NAME}.0.48.1" to "SW-PLANTA2-04",
            "${SnmpL2Tracer.OID_LLDP_REM_PORT_ID}.0.48.1" to "Gi1/0/49",
            "${SnmpL2Tracer.OID_LLDP_REM_SYS_CAP_ENABLED}.0.48.1" to byteArrayOf(0x20, 0x00),
            "${SnmpL2Tracer.OID_LLDP_REM_MAN_ADDR_IFID}.0.48.1.1.4.127.0.0.2" to 1
        )

        val sw2Mib = mapOf<String, Any>(
            SnmpL2Tracer.OID_SYS_NAME to "SW-PLANTA2-04",
            SnmpL2Tracer.OID_SYS_DESCR to "Aruba 2930F",
            "${SnmpL2Tracer.OID_IF_NAME}.14" to "Gi1/0/14",
            "${SnmpL2Tracer.OID_IF_OPER_STATUS}.14" to 1,
            "${SnmpL2Tracer.OID_IF_HIGH_SPEED}.14" to 1000,
            "${SnmpL2Tracer.OID_IF_IN_ERRORS}.14" to 4,
            "${SnmpL2Tracer.OID_IF_OUT_ERRORS}.14" to 0,
            "${SnmpL2Tracer.OID_DOT1D_BASE_PORT_IFINDEX}.14" to 14,
            "${SnmpL2Tracer.OID_DOT1Q_TP_FDB_PORT}.20.$macDec" to 14
        )

        val sw1 = MockSwitchAgent("127.0.0.1", 0, sw1Mib)
        val port = sw1.socket.localPort
        val sw2 = MockSwitchAgent("127.0.0.2", port, sw2Mib)
        sw1.start()
        sw2.start()

        try {
            val lookup = MacOuiLookup(mapOf("00:40:8C" to "Axis Communications AB"))
            val res = SnmpL2Tracer.traceL2Switches(
                seedSwitchIp = "127.0.0.1",
                target = targetMac,
                community = "public",
                port = port,
                maxHops = 5,
                timeoutMs = 1500,
                macLookup = lookup
            )

            assertTrue(res.reachedEndpointPort)
            assertEquals(2, res.totalSwitchHops)
            assertEquals("SW-PLANTA2-04", res.endpointSwitch)
            assertEquals("Gi1/0/14", res.endpointPort)
            assertTrue((res.targetVendor ?: "").contains("Axis"))
            assertEquals(NextHopType.SWITCH, res.hops[0].nextHopType)
            assertEquals(NextHopType.ENDPOINT, res.hops[1].nextHopType)
            assertEquals(4, res.hops[1].egressInErrors)
        } finally {
            sw1.stop()
            sw2.stop()
        }
    }
}
