package com.eduardiker.theotherside.network

import com.eduardiker.theotherside.model.HostSecurityAudit
import com.eduardiker.theotherside.model.LanSecurityAudit
import com.eduardiker.theotherside.model.RiskLevel
import com.eduardiker.theotherside.model.SecurityFinding
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.sync.Semaphore
import kotlinx.coroutines.sync.withPermit
import kotlinx.coroutines.withContext
import java.io.BufferedReader
import java.io.InputStreamReader
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.Inet4Address
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket

/**
 * Motor defensivo de ciberseguridad para Android (sin root ni dependencias nativas):
 * - Auditoría de puertos de riesgo y banners legacy (SSHv1, HTTP/Telnet/FTP).
 * - Comprobación no intrusiva de comunidades SNMPv2c por defecto ('public'/'private').
 * - Consulta NetBIOS UDP/137 (nombre Windows, dominio y MAC real incluso en Android 10+).
 * - Parser flexible de IPs (CIDR /24, rangos 192.168.1.1-50 o listas pegadas).
 */
object SecurityAuditor {

    data class AuditPortRule(
        val port: Int,
        val service: String,
        val severity: RiskLevel,
        val reason: String,
        val remediation: String
    )

    val AUDIT_RULES: Map<Int, AuditPortRule> = listOf(
        AuditPortRule(23, "Telnet", RiskLevel.CRITICO, "Administración en texto claro (credenciales visibles en red).", "Deshabilitar Telnet y migrar a SSHv2 restringido a VLAN de gestión."),
        AuditPortRule(2375, "Docker API sin TLS", RiskLevel.CRITICO, "API Docker expuesta sin cifrado ni autenticación.", "Cerrar 2375 y usar socket local o mTLS en 2376."),
        AuditPortRule(6379, "Redis", RiskLevel.CRITICO, "Base de datos en memoria expuesta en red.", "Enlazar a 127.0.0.1, activar ACL/contraseña y filtrar por firewall."),
        AuditPortRule(11211, "Memcached", RiskLevel.CRITICO, "Caché sin autenticación expuesta en red.", "Restringir a localhost o red privada con firewall."),
        AuditPortRule(27017, "MongoDB", RiskLevel.CRITICO, "Base de datos MongoDB accesible en red.", "Activar autenticación obligatoria, TLS y filtrar por firewall."),
        AuditPortRule(21, "FTP", RiskLevel.ALTO, "Transferencia y credenciales en texto claro.", "Sustituir FTP por SFTP (SSH) o FTPS explícito."),
        AuditPortRule(445, "SMB / CIFS", RiskLevel.ALTO, "Compartición Windows/Samba expuesta (riesgo movimiento lateral).", "Desactivar SMBv1, exigir firma SMBv3 y filtrar por VLAN."),
        AuditPortRule(1433, "MSSQL", RiskLevel.ALTO, "Motor SQL Server accesible directamente.", "Restringir al segmento de aplicación y exigir TLS."),
        AuditPortRule(3306, "MySQL / MariaDB", RiskLevel.ALTO, "Base de datos SQL expuesta en red.", "Limitar bind-address o filtrar por firewall."),
        AuditPortRule(3389, "RDP", RiskLevel.ALTO, "Escritorio remoto expuesto.", "Exigir NLA + MFA, colocar tras VPN/bastión y limitar IPs origen."),
        AuditPortRule(5432, "PostgreSQL", RiskLevel.ALTO, "Base de datos PostgreSQL accesible en red.", "Restringir pg_hba.conf, forzar scram-sha-256 y SSL."),
        AuditPortRule(5900, "VNC", RiskLevel.ALTO, "Control remoto gráfico sin cifrado fuerte.", "Encapsular VNC por túnel SSH o VPN."),
        AuditPortRule(9200, "Elasticsearch HTTP", RiskLevel.ALTO, "API de búsqueda/logs expuesta.", "Activar autenticación + TLS y restringir a red interna."),
        AuditPortRule(80, "HTTP plano", RiskLevel.MEDIO, "Panel web o servicio sin cifrado TLS.", "Redirigir a HTTPS (443) y desactivar gestión HTTP."),
        AuditPortRule(139, "NetBIOS", RiskLevel.MEDIO, "Protocolo heredado de compartición/nombres.", "Deshabilitar NetBIOS sobre TCP/IP si no es necesario."),
        AuditPortRule(389, "LDAP plano", RiskLevel.MEDIO, "Consultas de directorio sin cifrar.", "Migrar a LDAPS (636) o StartTLS + firma LDAP."),
        AuditPortRule(8080, "HTTP Alt / Proxy", RiskLevel.MEDIO, "Panel web o proxy sin cifrar.", "Publicar detrás de proxy inverso HTTPS."),
        AuditPortRule(8291, "MikroTik Winbox", RiskLevel.MEDIO, "Puerto de gestión Winbox accesible en esta red.", "Restringir Winbox (address=) a la VLAN de administración."),
        AuditPortRule(8728, "MikroTik API plano", RiskLevel.MEDIO, "API RouterOS sin cifrado TLS.", "Desactivar api (8728) y usar api-ssl (8729)."),
        AuditPortRule(9100, "JetDirect (Impresora)", RiskLevel.BAJO, "Puerto RAW de impresión sin autenticación.", "Aislar impresoras en VLAN dedicada."),
        AuditPortRule(22, "SSH", RiskLevel.INFO, "Administración remota cifrada SSH detectada.", "Verificar solo SSHv2, deshabilitar root por password y limitar a VLAN gestión.")
    ).associateBy { it.port }

    val LAN_FAST_AUDIT_PORTS = listOf(21, 23, 80, 389, 445, 1433, 2375, 3306, 3389, 5432, 5900, 6379, 8291, 9200, 27017)

    private val NBSTAT_QUERY = byteArrayOf(
        0x81.toByte(), 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x20, 0x43, 0x4B, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41,
        0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41,
        0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x00, 0x00, 0x21, 0x00, 0x01
    )

    private val CIDR_RE = Regex("""\b(?:\d{1,3}\.){3}\d{1,3}/\d{1,2}\b""")
    private val RANGE_SHORT_RE = Regex("""\b((?:\d{1,3}\.){3})(\d{1,3})-(\d{1,3})\b""")
    private val IPV4_RE = Regex("""\b(?:\d{1,3}\.){3}\d{1,3}\b""")

    fun ipv4ToLong(ip: String): Long {
        val parts = ip.split(".")
        if (parts.size != 4) return Long.MAX_VALUE
        var acc = 0L
        for (p in parts) {
            val v = p.toIntOrNull() ?: return Long.MAX_VALUE
            if (v !in 0..255) return Long.MAX_VALUE
            acc = (acc shl 8) or v.toLong()
        }
        return acc
    }

    fun longToIpv4(value: Long): String {
        return "${(value ushr 24) and 0xFF}.${(value ushr 16) and 0xFF}.${(value ushr 8) and 0xFF}.${value and 0xFF}"
    }

    /** Extrae y ordena numéricamente IPs desde CIDR (/24), rango (192.168.1.1-50) o lista pegada. */
    fun extractIpTargets(rawInput: String, maxHosts: Int = 254): List<String> {
        val text = rawInput.trim()
        if (text.isEmpty()) return emptyList()
        val found = linkedSetOf<String>()

        fun addIp(ip: String) {
            if (found.size < maxHosts && ipv4ToLong(ip) != Long.MAX_VALUE) {
                found.add(ip)
            }
        }

        // 1. Subredes CIDR
        CIDR_RE.findAll(text).forEach { m ->
            val parts = m.value.split("/")
            val ipNum = ipv4ToLong(parts[0])
            val prefix = parts.getOrNull(1)?.toIntOrNull() ?: -1
            if (ipNum != Long.MAX_VALUE && prefix in 16..32) {
                if (prefix == 32) {
                    addIp(longToIpv4(ipNum))
                } else {
                    val mask = if (prefix == 0) 0L else (0xFFFFFFFFL shl (32 - prefix)) and 0xFFFFFFFFL
                    val net = ipNum and mask
                    val bcast = net or (mask.inv() and 0xFFFFFFFFL)
                    var cur = net + 1
                    while (cur < bcast && found.size < maxHosts) {
                        addIp(longToIpv4(cur))
                        cur++
                    }
                }
            }
        }
        val woCidr = CIDR_RE.replace(text, " ")

        // 2. Rangos cortos (192.168.202.1-50)
        RANGE_SHORT_RE.findAll(woCidr).forEach { m ->
            val pfx = m.groupValues[1]
            val a = m.groupValues[2].toIntOrNull() ?: return@forEach
            val b = m.groupValues[3].toIntOrNull() ?: return@forEach
            val lo = minOf(a, b).coerceIn(0, 255)
            val hi = maxOf(a, b).coerceIn(0, 255)
            for (o in lo..hi) addIp("$pfx$o")
        }
        val woRange = RANGE_SHORT_RE.replace(woCidr, " ")

        // 3. IPs individuales
        IPV4_RE.findAll(woRange).forEach { m -> addIp(m.value) }

        return found.sortedBy { ipv4ToLong(it) }
    }

    // -----------------------------------------------------------------------
    // NetBIOS UDP/137 (Nombre Windows + Dominio + MAC real sin root)
    // -----------------------------------------------------------------------

    data class NetbiosInfo(
        val name: String? = null,
        val domain: String? = null,
        val mac: String? = null
    )

    fun parseNbstatResponse(data: ByteArray): NetbiosInfo {
        if (data.size < 57) return NetbiosInfo()
        var idx = 12
        while (idx < data.size && data[idx].toInt() != 0) {
            val step = data[idx].toInt() and 0xFF
            if ((step and 0xC0) == 0xC0) {
                idx += 2
                break
            }
            idx += step + 1
        }
        if (idx < data.size && data[idx].toInt() == 0) idx++
        idx += 10 // type(2) + class(2) + ttl(4) + rdlen(2)
        if (idx >= data.size) return NetbiosInfo()

        val numNames = data[idx].toInt() and 0xFF
        idx++
        var hostName: String? = null
        var domain: String? = null

        repeat(numNames) {
            if (idx + 18 > data.size) return@repeat
            val rawName = String(data, idx, 15, Charsets.US_ASCII).trim()
            val suffix = data[idx + 15].toInt() and 0xFF
            val flags = ((data[idx + 16].toInt() and 0xFF) shl 8) or (data[idx + 17].toInt() and 0xFF)
            val isGroup = (flags and 0x8000) != 0
            idx += 18
            if (suffix == 0x00 && rawName.isNotEmpty()) {
                if (!isGroup && hostName == null) hostName = rawName
                else if (isGroup && domain == null) domain = rawName
            }
        }

        var mac: String? = null
        if (idx + 6 <= data.size) {
            val mb = data.copyOfRange(idx, idx + 6)
            if (mb.any { it.toInt() != 0 }) {
                mac = mb.joinToString(":") { "%02X".format(it.toInt() and 0xFF) }
            }
        }
        return NetbiosInfo(name = hostName, domain = domain, mac = mac)
    }

    fun probeNetbiosSync(ip: String, port: Int = 137, timeoutMs: Int = 350): NetbiosInfo {
        return try {
            DatagramSocket().use { sock ->
                sock.soTimeout = timeoutMs
                val addr = InetAddress.getByName(ip)
                sock.send(DatagramPacket(NBSTAT_QUERY, NBSTAT_QUERY.size, addr, port))
                val buf = ByteArray(1024)
                val pkt = DatagramPacket(buf, buf.size)
                sock.receive(pkt)
                parseNbstatResponse(pkt.data.copyOf(pkt.length))
            }
        } catch (_: Exception) {
            NetbiosInfo()
        }
    }

    fun classifyDevice(
        vendor: String?,
        openPorts: List<Int>,
        snmpDescr: String?,
        netbiosName: String?
    ): String {
        val v = vendor.orEmpty().lowercase()
        val s = snmpDescr.orEmpty().lowercase()
        val p = openPorts.toSet()
        return when {
            8291 in p || 8728 in p || "mikrotik" in v || "routerboard" in v || "routeros" in s -> "Router/SW MikroTik"
            9100 in p || listOf("brother", "kyocera", "ricoh", "xerox", "epson", "canon").any { it in v } -> "Impresora"
            554 in p || listOf("axis", "hikvision", "dahua", "hanwha").any { it in v } -> "Cámara IP / NVR"
            listOf("d&m holdings", "denon", "marantz", "sonos", "yamaha").any { it in v } -> "Equipo AV / Audio"
            listOf("cisco", "aruba", "juniper", "fortinet", "ubiquiti", "cloud network", "netgear", "tp-link", "huawei").any { it in v || it in s } -> "Switch / Red / AP"
            2375 in p -> "Host Docker"
            p.any { it in setOf(1433, 3306, 5432, 6379, 27017) } -> "Servidor BD"
            3389 in p || (445 in p && 135 in p) || !netbiosName.isNullOrBlank() -> if (3389 in p || 389 in p) "Servidor Windows" else "PC Windows"
            22 in p -> "Linux / Appliance"
            p.any { it in setOf(80, 443, 8080, 8443) } -> "Equipo / Panel Web"
            23 in p -> "Equipo Telnet / IoT"
            else -> "Host LAN"
        }
    }

    fun computeRisk(findings: List<SecurityFinding>): Pair<RiskLevel, Int> {
        if (findings.isEmpty()) return RiskLevel.OK to 0
        val rawScore = findings.sumOf { it.severity.weight }.coerceAtMost(100)
        val sevs = findings.map { it.severity }.toSet()
        return when {
            RiskLevel.CRITICO in sevs -> RiskLevel.CRITICO to maxOf(rawScore, 80)
            RiskLevel.ALTO in sevs -> RiskLevel.ALTO to maxOf(rawScore, 55)
            RiskLevel.MEDIO in sevs -> RiskLevel.MEDIO to maxOf(rawScore, 25)
            RiskLevel.BAJO in sevs -> RiskLevel.BAJO to maxOf(rawScore, 10)
            else -> RiskLevel.INFO to rawScore
        }
    }

    private fun grabBannerSync(ip: String, port: Int, timeoutMs: Int): String? {
        return try {
            Socket().use { sock ->
                sock.connect(InetSocketAddress(ip, port), timeoutMs)
                sock.soTimeout = timeoutMs
                if (port in setOf(80, 8080)) {
                    val out = sock.getOutputStream()
                    out.write("HEAD / HTTP/1.0\r\nHost: $ip\r\n\r\n".toByteArray())
                    out.flush()
                    val reader = BufferedReader(InputStreamReader(sock.getInputStream()))
                    val lines = mutableListOf<String>()
                    repeat(8) {
                        val l = reader.readLine() ?: return@repeat
                        if (l.isBlank()) return@repeat
                        if (lines.isEmpty() || l.startsWith("Server:", ignoreCase = true)) {
                            lines.add(l.trim())
                        }
                    }
                    lines.joinToString(" · ").take(100).ifBlank { null }
                } else if (port in setOf(21, 22, 23)) {
                    val buf = ByteArray(160)
                    val n = sock.getInputStream().read(buf)
                    if (n > 0) {
                        String(buf, 0, n, Charsets.US_ASCII)
                            .replace(Regex("[^\\x20-\\x7E]"), " ")
                            .replace(Regex("\\s+"), " ")
                            .trim()
                            .take(100)
                            .ifBlank { null }
                    } else null
                } else null
            }
        } catch (_: Exception) {
            null
        }
    }

    fun probeDefaultSnmpSync(
        ip: String,
        port: Int = 161,
        timeoutMs: Int = 700,
        communities: List<String> = listOf("public", "private")
    ): List<SecurityFinding> {
        val hits = mutableListOf<SecurityFinding>()
        for (comm in communities) {
            try {
                val client = SnmpL2Tracer.SnmpUdpClient(host = ip, community = comm, port = port, timeoutMs = timeoutMs)
                val res = client.get(listOf(SnmpL2Tracer.OID_SYS_NAME, SnmpL2Tracer.OID_SYS_DESCR))
                if (res.isNotEmpty()) {
                    val sysName = (res[SnmpL2Tracer.OID_SYS_NAME] as? ByteArray)?.toString(Charsets.UTF_8)?.trim()
                    val sysDescr = (res[SnmpL2Tracer.OID_SYS_DESCR] as? ByteArray)?.toString(Charsets.UTF_8)?.trim()
                    val ev = listOfNotNull(sysName, sysDescr).filter { it.isNotBlank() }.joinToString(" · ").take(90)
                    val sev = if (comm == "private") RiskLevel.CRITICO else RiskLevel.ALTO
                    hits.add(
                        SecurityFinding(
                            port = port,
                            protocol = "UDP",
                            service = "SNMPv2c ('$comm')",
                            severity = sev,
                            evidence = ev.ifBlank { null },
                            reason = if (comm == "private") {
                                "Comunidad por defecto 'private' activa (posible escritura de configuración)."
                            } else {
                                "Comunidad por defecto 'public' activa (expone tablas MAC, VLANs e interfaces)."
                            },
                            remediation = "Desactivar comunidades por defecto ('public'/'private'), aplicar ACL y migrar a SNMPv3."
                        )
                    )
                }
            } catch (_: Exception) {
                // sin respuesta SNMP
            }
        }
        return hits
    }

    suspend fun auditHost(
        target: String,
        checkSnmpDefaults: Boolean = true,
        snmpPort: Int = 161,
        timeoutMs: Int = 550,
        portsSubset: List<Int>? = null
    ): HostSecurityAudit = withContext(Dispatchers.IO) {
        val clean = target.trim()
        val t0 = System.currentTimeMillis()
        val resolvedIp = try {
            val all = InetAddress.getAllByName(clean)
            (all.firstOrNull { it is Inet4Address } ?: all.firstOrNull())?.hostAddress
        } catch (_: Exception) {
            null
        }
        if (resolvedIp == null) {
            return@withContext HostSecurityAudit(
                target = clean,
                resolvedIp = null,
                overallRisk = RiskLevel.OK,
                riskScore = 0,
                durationMs = System.currentTimeMillis() - t0,
                findings = emptyList(),
                error = "No se pudo resolver '$clean' a una IPv4."
            )
        }

        val ports = portsSubset ?: AUDIT_RULES.keys.sorted()
        val sem = Semaphore(18)

        val findings = coroutineScope {
            val tcpDeferred = ports.map { port ->
                async {
                    sem.withPermit {
                        val open = try {
                            Socket().use { s ->
                                s.connect(InetSocketAddress(resolvedIp, port), timeoutMs)
                                true
                            }
                        } catch (_: Exception) {
                            false
                        }
                        if (!open) return@withPermit null
                        val rule = AUDIT_RULES[port] ?: AuditPortRule(port, "TCP/$port", RiskLevel.INFO, "Puerto TCP abierto.", "Verificar necesidad.")
                        val banner = grabBannerSync(resolvedIp, port, minOf(timeoutMs, 500))
                        var sev = rule.severity
                        var reason = rule.reason
                        var rem = rule.remediation
                        if (port == 22 && banner != null && banner.uppercase().startsWith("SSH-1.")) {
                            sev = RiskLevel.CRITICO
                            reason = "Servidor SSH anuncia protocolo obsoleto SSH-1.x."
                            rem = "Desactivar SSHv1 y forzar exclusivamente SSHv2."
                        }
                        SecurityFinding(
                            port = port,
                            protocol = "TCP",
                            service = rule.service,
                            severity = sev,
                            evidence = banner,
                            reason = reason,
                            remediation = rem
                        )
                    }
                }
            }
            val snmpDeferred = async {
                if (checkSnmpDefaults) probeDefaultSnmpSync(resolvedIp, snmpPort, maxOf(650, timeoutMs)) else emptyList()
            }
            (tcpDeferred.awaitAll().filterNotNull() + snmpDeferred.await())
                .sortedWith(compareBy({ it.severity.order }, { it.port }))
        }

        val (overall, score) = computeRisk(findings)
        val hasMikrotik = findings.any { it.port in setOf(8291, 8728) } && findings.any { it.port in setOf(21, 23, 80) }
        val snippet = if (hasMikrotik) {
            "/ip service disable telnet,ftp,www,api\n/ip service set ssh,winbox address=<VLAN_GESTION>/24"
        } else null

        HostSecurityAudit(
            target = clean,
            resolvedIp = resolvedIp,
            overallRisk = overall,
            riskScore = score,
            durationMs = System.currentTimeMillis() - t0,
            findings = findings,
            hardeningSnippet = snippet
        )
    }

    suspend fun auditLan(
        rawScope: String,
        checkSnmpDefaults: Boolean = true,
        onProgress: ((Int, Int) -> Unit)? = null
    ): LanSecurityAudit = withContext(Dispatchers.IO) {
        val t0 = System.currentTimeMillis()
        val targets = extractIpTargets(rawScope, maxHosts = 254)
        if (targets.isEmpty()) {
            return@withContext LanSecurityAudit(rawScope.trim(), 0, 0, emptyList())
        }

        val sem = Semaphore(24)
        var done = 0
        val total = targets.size

        val audited = coroutineScope {
            targets.map { ip ->
                async {
                    sem.withPermit {
                        val res = auditHost(
                            target = ip,
                            checkSnmpDefaults = checkSnmpDefaults,
                            timeoutMs = if (total > 32) 320 else 500,
                            portsSubset = LAN_FAST_AUDIT_PORTS
                        )
                        synchronized(this@withContext) {
                            done++
                            if (done % 6 == 0 || done == total) onProgress?.invoke(done, total)
                        }
                        if (res.findings.isNotEmpty()) res else null
                    }
                }
            }.awaitAll().filterNotNull()
        }.sortedWith(compareBy({ it.overallRisk.order }, { -it.riskScore }, { ipv4ToLong(it.resolvedIp ?: it.target) }))

        val mkCount = audited.count { h -> h.findings.any { it.port == 8291 } && h.findings.any { it.port in setOf(21, 23, 80) } }
        val snippet = if (mkCount > 0) {
            "# Bastionado rápido RouterOS ($mkCount MikroTik detectados):\n/ip service disable telnet,ftp,www,api\n/ip service set ssh,winbox address=<VLAN_GESTION>/24"
        } else null

        LanSecurityAudit(
            scope = rawScope.trim(),
            hostsChecked = total,
            durationMs = System.currentTimeMillis() - t0,
            hosts = audited,
            hardeningSnippet = snippet
        )
    }
}
