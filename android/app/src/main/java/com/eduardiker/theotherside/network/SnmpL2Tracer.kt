package com.eduardiker.theotherside.network

import com.eduardiker.theotherside.model.NextHopType
import com.eduardiker.theotherside.model.SnmpSwitchHop
import com.eduardiker.theotherside.model.SnmpTraceResult
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.io.ByteArrayOutputStream
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.Inet4Address
import java.net.InetAddress
import java.nio.ByteBuffer
import kotlin.random.Random

/**
 * Cliente SNMPv2c ASN.1/BER puro en Kotlin sobre UDP (sin dependencias nativas ni root)
 * y trazador de saltos L2 entre switches gestionados mediante BRIDGE/Q-BRIDGE-MIB + LLDP/CDP-MIB.
 */
object SnmpL2Tracer {
    const val TAG_INTEGER = 0x02
    const val TAG_OCTET_STRING = 0x04
    const val TAG_NULL = 0x05
    const val TAG_OID = 0x06
    const val TAG_SEQUENCE = 0x30
    const val TAG_IPADDRESS = 0x40
    const val TAG_COUNTER32 = 0x41
    const val TAG_GAUGE32 = 0x42
    const val TAG_TIMETICKS = 0x43
    const val TAG_COUNTER64 = 0x46

    const val PDU_GET_REQUEST = 0xA0
    const val PDU_GET_NEXT_REQUEST = 0xA1
    const val PDU_GET_RESPONSE = 0xA2

    private val END_OF_MIB_TAGS = setOf(0x80, 0x81, 0x82)

    // OIDs estándar
    const val OID_SYS_DESCR = "1.3.6.1.2.1.1.1.0"
    const val OID_SYS_NAME = "1.3.6.1.2.1.1.5.0"

    const val OID_IF_DESCR = "1.3.6.1.2.1.2.2.1.2"
    const val OID_IF_OPER_STATUS = "1.3.6.1.2.1.2.2.1.8"
    const val OID_IF_IN_ERRORS = "1.3.6.1.2.1.2.2.1.14"
    const val OID_IF_OUT_ERRORS = "1.3.6.1.2.1.2.2.1.20"
    const val OID_IF_NAME = "1.3.6.1.2.1.31.1.1.1.1"
    const val OID_IF_HIGH_SPEED = "1.3.6.1.2.1.31.1.1.1.15"

    const val OID_IP_NET_TO_MEDIA_PHYS = "1.3.6.1.2.1.4.22.1.2"

    const val OID_DOT1D_BASE_PORT_IFINDEX = "1.3.6.1.2.1.17.1.4.1.2"
    const val OID_DOT1D_TP_FDB_PORT = "1.3.6.1.2.1.17.4.3.1.2"
    const val OID_DOT1Q_TP_FDB_PORT = "1.3.6.1.2.1.17.7.1.2.2.1.2"

    const val OID_LLDP_LOC_PORT_ID = "1.0.8802.1.1.2.1.3.7.1.3"
    const val OID_LLDP_REM_PORT_ID = "1.0.8802.1.1.2.1.4.1.1.7"
    const val OID_LLDP_REM_SYS_NAME = "1.0.8802.1.1.2.1.4.1.1.9"
    const val OID_LLDP_REM_SYS_CAP_ENABLED = "1.0.8802.1.1.2.1.4.1.1.12"
    const val OID_LLDP_REM_MAN_ADDR_IFID = "1.0.8802.1.1.2.1.4.2.1.4"

    const val OID_CDP_CACHE_ADDRESS = "1.3.6.1.4.1.9.9.23.1.2.1.1.4"
    const val OID_CDP_CACHE_DEVICE_ID = "1.3.6.1.4.1.9.9.23.1.2.1.1.6"
    const val OID_CDP_CACHE_DEVICE_PORT = "1.3.6.1.4.1.9.9.23.1.2.1.1.7"
    const val OID_CDP_CACHE_CAPABILITIES = "1.3.6.1.4.1.9.9.23.1.2.1.1.9"

    private val OPER_STATUS_MAP = mapOf(
        1 to "up",
        2 to "down",
        3 to "testing",
        4 to "unknown",
        5 to "dormant",
        6 to "notPresent",
        7 to "lowerLayerDown"
    )

    // -----------------------------------------------------------------------
    // Codificador / Decodificador ASN.1 BER
    // -----------------------------------------------------------------------

    fun encodeTlv(tag: Int, payload: ByteArray): ByteArray {
        val out = ByteArrayOutputStream()
        out.write(tag)
        val len = payload.size
        if (len < 0x80) {
            out.write(len)
        } else {
            val lenBytes = mutableListOf<Byte>()
            var rem = len
            while (rem > 0) {
                lenBytes.add((rem and 0xFF).toByte())
                rem = rem ushr 8
            }
            lenBytes.reverse()
            out.write(0x80 or lenBytes.size)
            for (b in lenBytes) out.write(b.toInt() and 0xFF)
        }
        out.write(payload)
        return out.toByteArray()
    }

    fun encodeInt(value: Int, tag: Int = TAG_INTEGER): ByteArray {
        if (value == 0) return encodeTlv(tag, byteArrayOf(0))
        val buf = ByteBuffer.allocate(4).putInt(value).array()
        var start = 0
        while (start < buf.size - 1) {
            val curr = buf[start].toInt() and 0xFF
            val next = buf[start + 1].toInt() and 0xFF
            if ((curr == 0x00 && (next and 0x80) == 0) || (curr == 0xFF && (next and 0x80) != 0)) {
                start++
            } else {
                break
            }
        }
        return encodeTlv(tag, buf.copyOfRange(start, buf.size))
    }

    fun encodeOctetString(value: ByteArray): ByteArray = encodeTlv(TAG_OCTET_STRING, value)
    fun encodeOctetString(value: String): ByteArray = encodeOctetString(value.toByteArray(Charsets.UTF_8))

    fun encodeOid(oid: String): ByteArray {
        val parts = oid.trim('.').split(".").filter { it.isNotEmpty() }.map { it.toInt() }
        require(parts.size >= 2) { "OID inválido: $oid" }
        val out = ByteArrayOutputStream()
        out.write(parts[0] * 40 + parts[1])
        for (i in 2 until parts.size) {
            var sub = parts[i]
            if (sub < 0x80) {
                out.write(sub)
            } else {
                val enc = mutableListOf<Int>()
                while (sub > 0) {
                    enc.add(sub and 0x7F)
                    sub = sub ushr 7
                }
                enc.reverse()
                for (idx in enc.indices) {
                    val b = if (idx < enc.lastIndex) enc[idx] or 0x80 else enc[idx]
                    out.write(b)
                }
            }
        }
        return encodeTlv(TAG_OID, out.toByteArray())
    }

    fun encodeSnmpPacket(
        community: String,
        pduType: Int,
        requestId: Int,
        varbinds: List<Pair<String, ByteArray>>,
        version: Int = 1
    ): ByteArray {
        val vbOut = ByteArrayOutputStream()
        for ((oid, valTlv) in varbinds) {
            val vbBody = ByteArrayOutputStream().apply {
                write(encodeOid(oid))
                write(valTlv)
            }.toByteArray()
            vbOut.write(encodeTlv(TAG_SEQUENCE, vbBody))
        }
        val pduBody = ByteArrayOutputStream().apply {
            write(encodeInt(requestId))
            write(encodeInt(0))
            write(encodeInt(0))
            write(encodeTlv(TAG_SEQUENCE, vbOut.toByteArray()))
        }.toByteArray()

        val msgBody = ByteArrayOutputStream().apply {
            write(encodeInt(version))
            write(encodeOctetString(community))
            write(encodeTlv(pduType, pduBody))
        }.toByteArray()

        return encodeTlv(TAG_SEQUENCE, msgBody)
    }

    data class TlvDecoded(val tag: Int, val value: ByteArray, val nextOffset: Int)

    fun decodeTlv(data: ByteArray, offset: Int = 0): TlvDecoded {
        val tag = data[offset].toInt() and 0xFF
        val firstLen = data[offset + 1].toInt() and 0xFF
        val (length, pos) = if ((firstLen and 0x80) == 0) {
            firstLen to (offset + 2)
        } else {
            val count = firstLen and 0x7F
            var acc = 0
            for (i in 0 until count) {
                acc = (acc shl 8) or (data[offset + 2 + i].toInt() and 0xFF)
            }
            acc to (offset + 2 + count)
        }
        val slice = data.copyOfRange(pos, pos + length)
        return TlvDecoded(tag, slice, pos + length)
    }

    fun decodeOid(raw: ByteArray): String {
        if (raw.isEmpty()) return ""
        val first = raw[0].toInt() and 0xFF
        val parts = mutableListOf(first / 40, first % 40)
        var acc = 0
        for (i in 1 until raw.size) {
            val b = raw[i].toInt() and 0xFF
            acc = (acc shl 7) or (b and 0x7F)
            if ((b and 0x80) == 0) {
                parts.add(acc)
                acc = 0
            }
        }
        return parts.joinToString(".")
    }

    private fun decodeSignedInt(raw: ByteArray): Int {
        if (raw.isEmpty()) return 0
        var acc = if ((raw[0].toInt() and 0x80) != 0) -1 else 0
        for (b in raw) {
            acc = (acc shl 8) or (b.toInt() and 0xFF)
        }
        return acc
    }

    private fun decodeUnsignedLong(raw: ByteArray): Long {
        var acc = 0L
        for (b in raw) {
            acc = (acc shl 8) or (b.toLong() and 0xFF)
        }
        return acc
    }

    fun decodeValue(tag: Int, raw: ByteArray): Any? = when (tag) {
        TAG_INTEGER -> decodeSignedInt(raw)
        TAG_COUNTER32, TAG_GAUGE32, TAG_TIMETICKS, TAG_COUNTER64 -> decodeUnsignedLong(raw).toInt()
        TAG_IPADDRESS -> if (raw.size == 4) raw.joinToString(".") { (it.toInt() and 0xFF).toString() } else raw
        TAG_OID -> decodeOid(raw)
        TAG_OCTET_STRING -> raw
        TAG_NULL -> null
        else -> if (tag in END_OF_MIB_TAGS) null else raw
    }

    data class SnmpVarbind(val oid: String, val tag: Int, val value: Any?)
    data class SnmpResponse(val requestId: Int, val errorStatus: Int, val varbinds: List<SnmpVarbind>)

    fun decodeSnmpResponse(packet: ByteArray): SnmpResponse {
        val root = decodeTlv(packet, 0)
        require(root.tag == TAG_SEQUENCE) { "Paquete SNMP inválido." }
        val ver = decodeTlv(root.value, 0)
        val comm = decodeTlv(root.value, ver.nextOffset)
        val pdu = decodeTlv(root.value, comm.nextOffset)
        require(pdu.tag == PDU_GET_RESPONSE) { "PDU SNMP inesperada: ${pdu.tag}" }

        val reqTlv = decodeTlv(pdu.value, 0)
        val errTlv = decodeTlv(pdu.value, reqTlv.nextOffset)
        val errIdxTlv = decodeTlv(pdu.value, errTlv.nextOffset)
        val vbListTlv = decodeTlv(pdu.value, errIdxTlv.nextOffset)

        val varbinds = mutableListOf<SnmpVarbind>()
        var vp = 0
        while (vp < vbListTlv.value.size) {
            val vbSeq = decodeTlv(vbListTlv.value, vp)
            vp = vbSeq.nextOffset
            val oidTlv = decodeTlv(vbSeq.value, 0)
            val valTlv = decodeTlv(vbSeq.value, oidTlv.nextOffset)
            varbinds.add(
                SnmpVarbind(
                    oid = decodeOid(oidTlv.value),
                    tag = valTlv.tag,
                    value = decodeValue(valTlv.tag, valTlv.value)
                )
            )
        }
        return SnmpResponse(
            requestId = decodeSignedInt(reqTlv.value),
            errorStatus = decodeSignedInt(errTlv.value),
            varbinds = varbinds
        )
    }

    // -----------------------------------------------------------------------
    // Cliente UDP SNMPv2c
    // -----------------------------------------------------------------------

    class SnmpUdpClient(
        val host: String,
        private val community: String,
        val port: Int = 161,
        private val timeoutMs: Int = 2000
    ) {
        private fun exchange(packet: ByteArray): ByteArray {
            DatagramSocket().use { socket ->
                socket.soTimeout = timeoutMs
                val addr = InetAddress.getByName(host)
                socket.send(DatagramPacket(packet, packet.size, addr, port))
                val recvBuf = ByteArray(4096)
                val recvPkt = DatagramPacket(recvBuf, recvBuf.size)
                socket.receive(recvPkt)
                return recvPkt.data.copyOf(recvPkt.length)
            }
        }

        fun get(oids: List<String>): Map<String, Any?> {
            val reqId = Random.nextInt(1, Int.MAX_VALUE)
            val pkt = encodeSnmpPacket(
                community = community,
                pduType = PDU_GET_REQUEST,
                requestId = reqId,
                varbinds = oids.map { it to encodeTlv(TAG_NULL, byteArrayOf()) }
            )
            val resp = decodeSnmpResponse(exchange(pkt))
            if (resp.errorStatus != 0) return emptyMap()
            return resp.varbinds.filter { it.tag !in END_OF_MIB_TAGS }.associate { it.oid to it.value }
        }

        fun walk(baseOid: String, maxEntries: Int = 1000): Map<String, Any?> {
            val results = linkedMapOf<String, Any?>()
            var current = baseOid.trim('.')
            val prefix = "$current."
            for (i in 0 until maxEntries) {
                val reqId = Random.nextInt(1, Int.MAX_VALUE)
                val pkt = encodeSnmpPacket(
                    community = community,
                    pduType = PDU_GET_NEXT_REQUEST,
                    requestId = reqId,
                    varbinds = listOf(current to encodeTlv(TAG_NULL, byteArrayOf()))
                )
                val resp = try {
                    decodeSnmpResponse(exchange(pkt))
                } catch (_: Exception) {
                    break
                }
                if (resp.errorStatus != 0 || resp.varbinds.isEmpty()) break
                val first = resp.varbinds[0]
                if (first.tag in END_OF_MIB_TAGS || first.oid == current || !first.oid.startsWith(prefix)) break
                results[first.oid] = first.value
                current = first.oid
            }
            return results
        }
    }

    // -----------------------------------------------------------------------
    // Trazador de saltos L2 entre switches
    // -----------------------------------------------------------------------

    private fun bytesToString(v: Any?): String = when (v) {
        is ByteArray -> v.toString(Charsets.UTF_8).trim('\u0000', ' ', '\r', '\n')
        null -> ""
        else -> v.toString().trim()
    }

    private fun bytesToMac(v: Any?): String? =
        if (v is ByteArray && v.size == 6) v.joinToString(":") { "%02X".format(it) } else null

    private fun macToDecimalSuffix(mac: String): String =
        mac.split(":").joinToString(".") { it.toInt(16).toString() }

    private fun isIpv4(text: String): Boolean =
        try {
            InetAddress.getByName(text.trim()) is Inet4Address && text.trim().matches(Regex("""^\d{1,3}(\.\d{1,3}){3}$"""))
        } catch (_: Exception) {
            false
        }

    suspend fun traceL2Switches(
        seedSwitchIp: String,
        target: String,
        community: String,
        port: Int = 161,
        maxHops: Int = 10,
        timeoutMs: Int = 2000,
        macLookup: MacOuiLookup
    ): SnmpTraceResult = withContext(Dispatchers.IO) {
        val warnings = mutableListOf<String>()
        val hops = mutableListOf<SnmpSwitchHop>()

        val seedIpClean = seedSwitchIp.trim()
        val seedClient = SnmpUdpClient(seedIpClean, community, port, timeoutMs)

        // Resolver target (MAC directa o IP vía ARP local o ARP SNMP del switch inicial)
        var targetMac: String? = MacOuiLookup.normalizeMac(target)?.first
        if (targetMac == null && isIpv4(target)) {
            val ip = target.trim()
            val localArp = LanScanner.readArpTableBestEffort()[ip]
            if (localArp != null) {
                targetMac = localArp
                warnings.add("IP $ip resuelta a MAC $localArp desde tabla ARP local.")
            } else {
                try {
                    val snmpArp = seedClient.walk(OID_IP_NET_TO_MEDIA_PHYS, maxEntries = 500)
                    for ((oid, v) in snmpArp) {
                        if (oid.endsWith(".$ip")) {
                            val m = bytesToMac(v)
                            if (m != null) {
                                targetMac = m
                                warnings.add("IP $ip resuelta a MAC $m desde la tabla ARP SNMP del switch inicial.")
                                break
                            }
                        }
                    }
                } catch (_: Exception) {
                    // ignore
                }
            }
        }

        if (targetMac == null) {
            return@withContext SnmpTraceResult(
                targetInput = target,
                targetMac = null,
                targetVendor = null,
                seedSwitchIp = seedIpClean,
                totalSwitchHops = 0,
                reachedEndpointPort = false,
                endpointSwitch = null,
                endpointPort = null,
                hops = emptyList(),
                warnings = listOf("No se pudo interpretar ni resolver '$target' como una MAC válida.")
            )
        }

        val vendorInfo = macLookup.lookup(targetMac, allowOnline = true)
        var currentIp = seedIpClean
        val visited = mutableSetOf<String>()
        var reachedEndpoint = false
        var endpointSwitch: String? = null
        var endpointPort: String? = null

        for (hopIdx in 1..maxHops.coerceIn(1, 25)) {
            if (currentIp in visited) {
                warnings.add("Bucle de topología detectado al volver a $currentIp.")
                break
            }
            visited.add(currentIp)

            val client = SnmpUdpClient(currentIp, community, port, timeoutMs)
            val sysInfo = try {
                client.get(listOf(OID_SYS_NAME, OID_SYS_DESCR))
            } catch (e: Exception) {
                hops.add(
                    SnmpSwitchHop(
                        hopIndex = hopIdx,
                        switchIp = currentIp,
                        sysName = null,
                        sysDescr = null,
                        egressIfIndex = null,
                        egressPort = null,
                        egressSpeedMbps = null,
                        egressOperStatus = null,
                        egressInErrors = null,
                        egressOutErrors = null,
                        vlanId = null,
                        nextHopType = NextHopType.ERROR,
                        nextDeviceName = null,
                        nextDeviceIp = null,
                        nextDevicePort = null,
                        discoveryProtocol = "NONE",
                        notes = listOf("Error SNMP en $currentIp: ${e.message}")
                    )
                )
                warnings.add("Sin respuesta SNMP desde $currentIp:$port (${e.message}).")
                break
            }

            if (sysInfo.isEmpty()) {
                warnings.add("Switch $currentIp no devolvió sysName/sysDescr (revisa comunidad SNMP).")
                break
            }

            val sysName = bytesToString(sysInfo[OID_SYS_NAME]).ifEmpty { currentIp }
            val sysDescr = bytesToString(sysInfo[OID_SYS_DESCR]).ifEmpty { null }

            fun byLastIdx(tbl: Map<String, Any?>): Map<Int, Any?> =
                tbl.entries.mapNotNull { (oid, v) ->
                    oid.substringAfterLast(".").toIntOrNull()?.let { it to v }
                }.toMap()

            val ifNames = byLastIdx(client.walk(OID_IF_NAME, 400)).mapValues { bytesToString(it.value) }
            val ifDescrs = byLastIdx(client.walk(OID_IF_DESCR, 400)).mapValues { bytesToString(it.value) }
            val ifStatus = byLastIdx(client.walk(OID_IF_OPER_STATUS, 400))
            val ifSpeed = byLastIdx(client.walk(OID_IF_HIGH_SPEED, 400))
            val ifInErr = byLastIdx(client.walk(OID_IF_IN_ERRORS, 400))
            val ifOutErr = byLastIdx(client.walk(OID_IF_OUT_ERRORS, 400))
            val bpToIfIdx = byLastIdx(client.walk(OID_DOT1D_BASE_PORT_IFINDEX, 400))
                .mapNotNull { (k, v) -> (v as? Int)?.let { k to it } }.toMap()

            val macDec = macToDecimalSuffix(targetMac)
            var bridgePort: Int? = null
            var vlanId: Int? = null

            val qBridge = client.walk(OID_DOT1Q_TP_FDB_PORT, 1200)
            for ((oid, v) in qBridge) {
                if (oid.endsWith(".$macDec") && v is Int && v > 0) {
                    bridgePort = v
                    val rel = oid.removePrefix("$OID_DOT1Q_TP_FDB_PORT.").split(".")
                    if (rel.size == 7) vlanId = rel[0].toIntOrNull()
                    break
                }
            }

            if (bridgePort == null) {
                val directOid = "$OID_DOT1D_TP_FDB_PORT.$macDec"
                val directVal = try { client.get(listOf(directOid))[directOid] } catch (_: Exception) { null }
                if (directVal is Int && directVal > 0) {
                    bridgePort = directVal
                } else {
                    val dBridge = client.walk(OID_DOT1D_TP_FDB_PORT, 1200)
                    for ((oid, v) in dBridge) {
                        if (oid.endsWith(".$macDec") && v is Int && v > 0) {
                            bridgePort = v
                            break
                        }
                    }
                }
            }

            val egressIfIndex = bridgePort?.let { bpToIfIdx[it] ?: it }
            val egressPort = egressIfIndex?.let { ifNames[it]?.ifEmpty { null } ?: ifDescrs[it]?.ifEmpty { null } ?: "ifIndex-$it" }
            val inErrors = egressIfIndex?.let { ifInErr[it] as? Int }
            val outErrors = egressIfIndex?.let { ifOutErr[it] as? Int }
            val speedMbps = egressIfIndex?.let { ifSpeed[it] as? Int }
            val operStatus = egressIfIndex?.let { OPER_STATUS_MAP[ifStatus[it] as? Int] }

            val notes = mutableListOf<String>()
            if ((inErrors ?: 0) > 0 || (outErrors ?: 0) > 0) {
                notes.add("Puerto $egressPort con errores físicos: ${inErrors ?: 0} RX / ${outErrors ?: 0} TX.")
            }

            if (egressIfIndex == null) {
                notes.add("La MAC $targetMac no aparece en la tabla FDB de $sysName.")
                hops.add(
                    SnmpSwitchHop(
                        hopIndex = hopIdx,
                        switchIp = currentIp,
                        sysName = sysName,
                        sysDescr = sysDescr,
                        egressIfIndex = null,
                        egressPort = null,
                        egressSpeedMbps = null,
                        egressOperStatus = null,
                        egressInErrors = null,
                        egressOutErrors = null,
                        vlanId = null,
                        nextHopType = NextHopType.UNKNOWN,
                        nextDeviceName = null,
                        nextDeviceIp = null,
                        nextDevicePort = null,
                        discoveryProtocol = "NONE",
                        notes = notes
                    )
                )
                break
            }

            // Buscar vecino LLDP o CDP en ese puerto de salida
            var proto = "NONE"
            var nbName: String? = null
            var nbIp: String? = null
            var nbPort: String? = null
            var nbIsSwitch = false

            val lldpLocId = client.walk(OID_LLDP_LOC_PORT_ID, 250)
            val lldpRemSys = client.walk(OID_LLDP_REM_SYS_NAME, 250)
            val lldpRemPort = client.walk(OID_LLDP_REM_PORT_ID, 250)
            val lldpRemMan = client.walk(OID_LLDP_REM_MAN_ADDR_IFID, 250)
            val lldpRemCap = client.walk(OID_LLDP_REM_SYS_CAP_ENABLED, 250)

            val candidateLocNums = mutableSetOf(egressIfIndex)
            if (bridgePort != null) candidateLocNums.add(bridgePort)
            for ((oid, v) in lldpLocId) {
                val locNum = oid.substringAfterLast(".").toIntOrNull() ?: continue
                if (egressPort != null && bytesToString(v).equals(egressPort, ignoreCase = true)) {
                    candidateLocNums.add(locNum)
                }
            }

            var matchedPrefix: String? = null
            for ((oid, v) in lldpRemSys) {
                val rel = oid.removePrefix("$OID_LLDP_REM_SYS_NAME.").split(".")
                if (rel.size >= 3) {
                    val locNum = rel[1].toIntOrNull()
                    if (locNum != null && locNum in candidateLocNums) {
                        matchedPrefix = "${rel[0]}.${rel[1]}.${rel[2]}"
                        nbName = bytesToString(v)
                        proto = "LLDP"
                        break
                    }
                }
            }

            if (matchedPrefix != null) {
                nbPort = lldpRemPort["$OID_LLDP_REM_PORT_ID.$matchedPrefix"]?.let { bytesToString(it) }
                val manPrefix = "$OID_LLDP_REM_MAN_ADDR_IFID.$matchedPrefix."
                for (oid in lldpRemMan.keys) {
                    if (oid.startsWith(manPrefix)) {
                        val tail = oid.removePrefix(manPrefix).split(".")
                        if (tail.size >= 6 && tail[0] == "1" && tail[1] == "4") {
                            nbIp = tail.subList(2, 6).joinToString(".")
                            break
                        }
                    }
                }
                val cap = lldpRemCap["$OID_LLDP_REM_SYS_CAP_ENABLED.$matchedPrefix"] as? ByteArray
                if (cap != null && cap.isNotEmpty()) {
                    val b0 = cap[0].toInt() and 0xFF
                    if ((b0 and 0x20) != 0 || (b0 and 0x08) != 0 || nbIp != null) nbIsSwitch = true
                } else if (nbIp != null) {
                    nbIsSwitch = true
                }
            }

            // Fallback CISCO-CDP-MIB
            if (proto == "NONE") {
                val cdpDev = client.walk(OID_CDP_CACHE_DEVICE_ID, 250)
                val cdpPort = client.walk(OID_CDP_CACHE_DEVICE_PORT, 250)
                val cdpAddr = client.walk(OID_CDP_CACHE_ADDRESS, 250)
                val cdpCap = client.walk(OID_CDP_CACHE_CAPABILITIES, 250)
                val cdpPrefix = "$OID_CDP_CACHE_DEVICE_ID.$egressIfIndex."

                for ((oid, v) in cdpDev) {
                    if (oid.startsWith(cdpPrefix)) {
                        val devIdx = oid.substringAfterLast(".")
                        proto = "CDP"
                        nbName = bytesToString(v)
                        nbPort = cdpPort["$OID_CDP_CACHE_DEVICE_PORT.$egressIfIndex.$devIdx"]?.let { bytesToString(it) }
                        val addrBytes = cdpAddr["$OID_CDP_CACHE_ADDRESS.$egressIfIndex.$devIdx"] as? ByteArray
                        if (addrBytes != null && addrBytes.size == 4) {
                            nbIp = addrBytes.joinToString(".") { (it.toInt() and 0xFF).toString() }
                        }
                        val capBytes = cdpCap["$OID_CDP_CACHE_CAPABILITIES.$egressIfIndex.$devIdx"] as? ByteArray
                        if (capBytes != null && capBytes.size >= 4) {
                            val bits = ByteBuffer.wrap(capBytes, 0, 4).int
                            nbIsSwitch = (bits and (0x01 or 0x02 or 0x08)) != 0
                        } else if (nbIp != null) {
                            nbIsSwitch = true
                        }
                        break
                    }
                }
            }

            if (nbIsSwitch && !nbIp.isNullOrBlank()) {
                val isLoop = nbIp in visited
                notes.add("Troncal $proto hacia ${nbName ?: nbIp} (${nbPort ?: "uplink"}).")
                hops.add(
                    SnmpSwitchHop(
                        hopIndex = hopIdx,
                        switchIp = currentIp,
                        sysName = sysName,
                        sysDescr = sysDescr,
                        egressIfIndex = egressIfIndex,
                        egressPort = egressPort,
                        egressSpeedMbps = speedMbps,
                        egressOperStatus = operStatus,
                        egressInErrors = inErrors,
                        egressOutErrors = outErrors,
                        vlanId = vlanId,
                        nextHopType = if (isLoop) NextHopType.LOOP else NextHopType.SWITCH,
                        nextDeviceName = nbName,
                        nextDeviceIp = nbIp,
                        nextDevicePort = nbPort,
                        discoveryProtocol = proto,
                        notes = notes
                    )
                )
                if (isLoop) break
                currentIp = nbIp
            } else {
                reachedEndpoint = true
                endpointSwitch = sysName
                endpointPort = egressPort
                notes.add("Puerto final localizado en $sysName → $egressPort.")
                hops.add(
                    SnmpSwitchHop(
                        hopIndex = hopIdx,
                        switchIp = currentIp,
                        sysName = sysName,
                        sysDescr = sysDescr,
                        egressIfIndex = egressIfIndex,
                        egressPort = egressPort,
                        egressSpeedMbps = speedMbps,
                        egressOperStatus = operStatus,
                        egressInErrors = inErrors,
                        egressOutErrors = outErrors,
                        vlanId = vlanId,
                        nextHopType = NextHopType.ENDPOINT,
                        nextDeviceName = nbName ?: vendorInfo.vendor,
                        nextDeviceIp = null,
                        nextDevicePort = nbPort,
                        discoveryProtocol = if (proto != "NONE") proto else "FDB",
                        notes = notes
                    )
                )
                break
            }
        }

        SnmpTraceResult(
            targetInput = target,
            targetMac = targetMac,
            targetVendor = vendorInfo.vendor,
            seedSwitchIp = seedIpClean,
            totalSwitchHops = hops.size,
            reachedEndpointPort = reachedEndpoint,
            endpointSwitch = endpointSwitch,
            endpointPort = endpointPort,
            hops = hops,
            warnings = warnings
        )
    }
}
