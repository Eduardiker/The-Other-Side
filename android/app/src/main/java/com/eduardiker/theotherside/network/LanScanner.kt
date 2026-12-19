package com.eduardiker.theotherside.network

import com.eduardiker.theotherside.model.LanHost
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
 * Escáner activo de red local /24 en coroutines (ICMP + puertos de infraestructura TCP)
 * con lectura oportunista de `/proc/net/arp` cuando el dispositivo lo permite.
 */
object LanScanner {
    private val INFRA_PORTS = listOf(22, 80, 443, 445, 3389, 8080)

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
        onProgress: ((Int, Int) -> Unit)? = null
    ): List<LanHost> = withContext(Dispatchers.IO) {
        val octets = localIpv4.split(".")
        if (octets.size != 4) return@withContext emptyList()
        val prefix = "${octets[0]}.${octets[1]}.${octets[2]}"

        val sem = Semaphore(40)
        var scanned = 0
        val total = 254

        val arpBefore = readArpTableBestEffort()

        val found = coroutineScope {
            (1..254).map { hostOctet ->
                async {
                    val ip = "$prefix.$hostOctet"
                    sem.withPermit {
                        val t0 = System.nanoTime()
                        val reachable = try {
                            InetAddress.getByName(ip).isReachable(260)
                        } catch (_: Exception) {
                            false
                        }
                        val openPorts = mutableListOf<Int>()
                        if (reachable || ip == gatewayIp || ip == localIpv4) {
                            for (port in INFRA_PORTS) {
                                if (isTcpPortOpen(ip, port, 160)) {
                                    openPorts.add(port)
                                }
                            }
                        } else {
                            // Sonda TCP rápida a puertos 80/443/22 por si el equipo bloquea ICMP
                            for (port in listOf(80, 443, 22)) {
                                if (isTcpPortOpen(ip, port, 140)) {
                                    openPorts.add(port)
                                }
                            }
                        }

                        val elapsedMs = ((System.nanoTime() - t0) / 1_000_000.0)
                        synchronized(this@withContext) {
                            scanned++
                            if (scanned % 8 == 0 || scanned == total) {
                                onProgress?.invoke(scanned, total)
                            }
                        }

                        if (reachable || openPorts.isNotEmpty() || ip == gatewayIp) {
                            val hostname = try {
                                val h = InetAddress.getByName(ip).canonicalHostName
                                if (h != ip) h else null
                            } catch (_: Exception) {
                                null
                            }
                            Triple(ip, hostname, Pair(if (reachable) Math.round(elapsedMs * 10.0) / 10.0 else null, openPorts))
                        } else {
                            null
                        }
                    }
                }
            }.awaitAll().filterNotNull()
        }

        val arpAfter = readArpTableBestEffort()
        val arpMap = arpBefore + arpAfter

        found.map { (ip, hostname, metrics) ->
            val mac = arpMap[ip]
            val vendor = mac?.let { macLookup.lookupOffline(it).vendor }
            LanHost(
                ip = ip,
                hostname = hostname,
                mac = mac,
                vendor = vendor,
                rttMs = metrics.first,
                openPorts = metrics.second,
                isGateway = ip == gatewayIp
            )
        }.sortedBy { it.ip.substringAfterLast(".").toIntOrNull() ?: 999 }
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
