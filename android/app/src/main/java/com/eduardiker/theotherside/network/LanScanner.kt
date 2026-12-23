package com.eduardiker.theotherside.network

import com.eduardiker.theotherside.model.LanHost
import com.eduardiker.theotherside.model.RiskLevel
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.sync.Semaphore
import kotlinx.coroutines.sync.withPermit
import kotlinx.coroutines.withContext
import java.io.File
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket

/**
 * Perfilador masivo de IPs 360° para Android en coroutines (sin root):
 * - Acepta /24 local, cualquier CIDR, rango (192.168.202.1-50) o lista pegada de IPs.
 * - Combina ICMP + 15 puertos clave + NetBIOS UDP/137 (nombre/dominio/MAC real en Android 10+)
 *   + SNMP sysName/sysDescr + /proc/net/arp (best-effort) + clasificación de dispositivo y riesgo.
 */
object LanScanner {
    private val PROFILE_PORTS = listOf(21, 22, 23, 53, 80, 135, 443, 445, 554, 3306, 3389, 5900, 8080, 8291, 9100)
    private val QUICK_WAKE_PORTS = listOf(80, 443, 22, 23, 445, 8291)

    fun readArpTableBestEffort(): Map<String, String> {
        val map = linkedMapOf<String, String>()
        try {
            val arpFile = File("/proc/net/arp")
            if (arpFile.exists() && arpFile.canRead()) {
                arpFile.readLines().drop(1).forEach { line ->
                    val parts = line.trim().split(Regex("\\s+"))
                    if (parts.size >= 4) {
                        val ip = parts[0]
                        val mac = parts[3].uppercase()
                        if (mac != "00:00:00:00:00:00" && mac.length == 17) {
                            map[ip] = mac
                        }
                    }
                }
            }
        } catch (_: Exception) {
            // Bloqueado por SELinux en Android 10+ sin root
        }
        return map
    }

    suspend fun scanLocal24(
        localIpv4: String,
        gatewayIp: String?,
        macLookup: MacOuiLookup,
        snmpCommunity: String? = "public",
        onProgress: ((Int, Int) -> Unit)? = null
    ): List<LanHost> {
        val octets = localIpv4.split(".")
        if (octets.size != 4) return emptyList()
        val cidr = "${octets[0]}.${octets[1]}.${octets[2]}.0/24"
        return scanTargets(
            rawScope = cidr,
            localIpv4 = localIpv4,
            gatewayIp = gatewayIp,
            macLookup = macLookup,
            snmpCommunity = snmpCommunity,
            onProgress = onProgress
        )
    }

    suspend fun scanTargets(
        rawScope: String,
        localIpv4: String?,
        gatewayIp: String?,
        macLookup: MacOuiLookup,
        snmpCommunity: String? = "public",
        onProgress: ((Int, Int) -> Unit)? = null
    ): List<LanHost> = withContext(Dispatchers.IO) {
        val targets = SecurityAuditor.extractIpTargets(rawScope, maxHosts = 254)
        if (targets.isEmpty()) return@withContext emptyList()

        val sem = Semaphore(36)
        var scanned = 0
        val total = targets.size
        val arpBefore = readArpTableBestEffort()
        val portTimeout = if (total > 32) 150 else 280

        data class RawScanRow(
            val ip: String,
            val hostname: String?,
            val rttMs: Double?,
            val openPorts: List<Int>,
            val nb: SecurityAuditor.NetbiosInfo,
            val snmpName: String?,
            val snmpDescr: String?,
            val snmpCommHit: String?
        )

        val found = coroutineScope {
            targets.map { ip ->
                async {
                    sem.withPermit {
                        val t0 = System.nanoTime()
                        val reachable = try {
                            InetAddress.getByName(ip).isReachable(220)
                        } catch (_: Exception) {
                            false
                        }

                        val openPorts = mutableListOf<Int>()
                        if (reachable || ip == gatewayIp || ip == localIpv4 || total <= 24) {
                            for (port in PROFILE_PORTS) {
                                if (isTcpPortOpen(ip, port, portTimeout)) openPorts.add(port)
                            }
                        } else {
                            for (port in QUICK_WAKE_PORTS) {
                                if (isTcpPortOpen(ip, port, 120)) openPorts.add(port)
                            }
                            if (openPorts.isNotEmpty()) {
                                for (port in PROFILE_PORTS) {
                                    if (port !in openPorts && isTcpPortOpen(ip, port, portTimeout)) openPorts.add(port)
                                }
                                openPorts.sort()
                            }
                        }

                        val elapsedMs = Math.round(((System.nanoTime() - t0) / 1_000_000.0) * 10.0) / 10.0

                        val isAlive = reachable || openPorts.isNotEmpty() || ip == gatewayIp
                        val row = if (isAlive) {
                            val hostname = try {
                                val h = InetAddress.getByName(ip).canonicalHostName
                                if (h != ip) h else null
                            } catch (_: Exception) {
                                null
                            }
                            val nb = SecurityAuditor.probeNetbiosSync(ip, timeoutMs = 260)

                            var snmpName: String? = null
                            var snmpDescr: String? = null
                            var snmpCommHit: String? = null
                            val comm = snmpCommunity?.trim().orEmpty()
                            if (comm.isNotEmpty()) {
                                try {
                                    val client = SnmpL2Tracer.SnmpUdpClient(ip, comm, 161, 450)
                                    val res = client.get(listOf(SnmpL2Tracer.OID_SYS_NAME, SnmpL2Tracer.OID_SYS_DESCR))
                                    if (res.isNotEmpty()) {
                                        snmpCommHit = comm
                                        snmpName = (res[SnmpL2Tracer.OID_SYS_NAME] as? ByteArray)?.toString(Charsets.UTF_8)?.trim()?.ifBlank { null }
                                        snmpDescr = (res[SnmpL2Tracer.OID_SYS_DESCR] as? ByteArray)?.toString(Charsets.UTF_8)?.trim()?.ifBlank { null }
                                    }
                                } catch (_: Exception) {
                                    // sin respuesta SNMP
                                }
                            }
                            RawScanRow(
                                ip = ip,
                                hostname = hostname,
                                rttMs = if (reachable) elapsedMs else null,
                                openPorts = openPorts.sorted(),
                                nb = nb,
                                snmpName = snmpName,
                                snmpDescr = snmpDescr,
                                snmpCommHit = snmpCommHit
                            )
                        } else null

                        synchronized(this@withContext) {
                            scanned++
                            if (scanned % 8 == 0 || scanned == total) {
                                onProgress?.invoke(scanned, total)
                            }
                        }
                        row
                    }
                }
            }.awaitAll().filterNotNull()
        }

        val arpMap = arpBefore + readArpTableBestEffort()

        found.map { row ->
            val mac = arpMap[row.ip] ?: row.nb.mac
            val vendor = mac?.let { macLookup.lookupOffline(it).vendor }
            val devType = SecurityAuditor.classifyDevice(vendor, row.openPorts, row.snmpDescr, row.nb.name)

            val portRisk = row.openPorts.mapNotNull { SecurityAuditor.AUDIT_RULES[it]?.severity }
            val snmpRisk = when (row.snmpCommHit) {
                "private" -> RiskLevel.CRITICO
                "public" -> RiskLevel.ALTO
                else -> null
            }
            val worstRisk = (portRisk + listOfNotNull(snmpRisk))
                .filter { it != RiskLevel.INFO }
                .minByOrNull { it.order } ?: RiskLevel.OK

            val highlights = buildList {
                row.nb.domain?.let { add("Dom:$it") }
                row.snmpDescr?.let { add("SNMP:${it.take(40)}") }
            }

            LanHost(
                ip = row.ip,
                hostname = row.hostname,
                mac = mac,
                vendor = vendor,
                rttMs = row.rttMs,
                openPorts = row.openPorts,
                isGateway = row.ip == gatewayIp,
                netbiosName = row.nb.name,
                netbiosDomain = row.nb.domain,
                snmpSysName = row.snmpName,
                snmpSysDescr = row.snmpDescr,
                snmpCommunity = row.snmpCommHit,
                deviceType = devType,
                risk = worstRisk,
                highlights = highlights
            )
        }.sortedBy { SecurityAuditor.ipv4ToLong(it.ip) }
    }

    private fun isTcpPortOpen(ip: String, port: Int, timeoutMs: Int): Boolean {
        return try {
            Socket().use { sock ->
                sock.connect(InetSocketAddress(ip, port), timeoutMs)
                true
            }
        } catch (_: Exception) {
            false
        }
    }
}
