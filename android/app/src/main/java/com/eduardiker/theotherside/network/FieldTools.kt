package com.eduardiker.theotherside.network

import com.eduardiker.theotherside.model.HttpTlsResult
import com.eduardiker.theotherside.model.PathMtuResult
import com.eduardiker.theotherside.model.SubnetCalcResult
import com.eduardiker.theotherside.model.SubnetSplitItem
import com.eduardiker.theotherside.model.WolResult
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.io.BufferedReader
import java.io.InputStreamReader
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.Inet4Address
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.net.URI
import java.security.SecureRandom
import java.security.cert.X509Certificate
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.TimeZone
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLSocket
import javax.net.ssl.TrustManager
import javax.net.ssl.X509TrustManager

/**
 * Utilidades de campo puras en Kotlin para Android (sin root ni librerías externas):
 * - Calculadora CIDR / Wildcard / Subredes (100% offline).
 * - Inspector HTTP / Certificado SSL-TLS (soporta autofirmados y calcula días hasta caducidad).
 * - Descubrimiento Path-MTU (búsqueda binaria con bit DF para VPNs/PPPoE).
 * - Wake-on-LAN (Magic Packet UDP de 102 bytes).
 */
object FieldTools {

    private const val IP_ICMP_OVERHEAD = 28
    private val TITLE_RE = Regex("<title[^>]*>(.*?)</title>", setOf(RegexOption.IGNORE_CASE, RegexOption.DOT_MATCHES_ALL))

    // -----------------------------------------------------------------------
    // Calculadora CIDR / Wildcard / Subredes
    // -----------------------------------------------------------------------

    fun calculateSubnet(rawInput: String, splitPrefix: Int? = null): SubnetCalcResult {
        val clean = rawInput.trim()
        require(clean.isNotEmpty()) { "Introduce un CIDR (ej. 192.168.10.45/26) o 'IP MÁSCARA'." }

        val ipStr: String
        val prefix: Int
        val tokens = clean.split(Regex("\\s+"))
        if (tokens.size == 2 && !clean.contains("/")) {
            ipStr = tokens[0]
            val maskLong = SecurityAuditor.ipv4ToLong(tokens[1])
            require(maskLong != Long.MAX_VALUE) { "Máscara inválida: ${tokens[1]}" }
            prefix = java.lang.Long.bitCount(maskLong)
        } else {
            val parts = clean.split("/")
            require(parts.size == 2) { "Formato esperado: IP/prefijo (ej. 10.20.30.0/24)." }
            ipStr = parts[0].trim()
            prefix = parts[1].trim().toIntOrNull() ?: throw IllegalArgumentException("Prefijo inválido.")
        }

        require(prefix in 0..32) { "El prefijo debe estar entre /0 y /32." }
        val ipLong = SecurityAuditor.ipv4ToLong(ipStr)
        require(ipLong != Long.MAX_VALUE) { "Dirección IPv4 inválida: $ipStr" }

        val maskLong = if (prefix == 0) 0L else (0xFFFFFFFFL shl (32 - prefix)) and 0xFFFFFFFFL
        val wildcardLong = maskLong.inv() and 0xFFFFFFFFL
        val netLong = ipLong and maskLong
        val bcastLong = netLong or wildcardLong
        val totalAddrs = 1L shl (32 - prefix)

        val firstUsable: String
        val lastUsable: String
        val usable: Long
        when (prefix) {
            32 -> {
                firstUsable = SecurityAuditor.longToIpv4(netLong)
                lastUsable = firstUsable
                usable = 1L
            }
            31 -> {
                firstUsable = SecurityAuditor.longToIpv4(netLong)
                lastUsable = SecurityAuditor.longToIpv4(bcastLong)
                usable = 2L
            }
            else -> {
                firstUsable = SecurityAuditor.longToIpv4(netLong + 1)
                lastUsable = SecurityAuditor.longToIpv4(bcastLong - 1)
                usable = maxOf(0L, totalAddrs - 2)
            }
        }

        val firstOctet = ((ipLong ushr 24) and 0xFF).toInt()
        val secondOctet = ((ipLong ushr 16) and 0xFF).toInt()
        val scope = when {
            firstOctet == 127 -> "Loopback (127.0.0.0/8)"
            firstOctet == 169 && secondOctet == 254 -> "Link-Local / APIPA (169.254.0.0/16)"
            firstOctet == 100 && secondOctet in 64..127 -> "CGNAT (RFC 6598)"
            firstOctet == 10 || (firstOctet == 172 && secondOctet in 16..31) || (firstOctet == 192 && secondOctet == 168) -> "Privada (RFC 1918)"
            firstOctet in 224..239 -> "Multicast"
            else -> "Pública"
        }

        val splits = mutableListOf<SubnetSplitItem>()
        if (splitPrefix != null) {
            require(splitPrefix > prefix && splitPrefix <= 32) { "El nuevo prefijo /$splitPrefix debe ser mayor que /$prefix y <= 32." }
            val step = 1L shl (32 - splitPrefix)
            var cur = netLong
            var count = 0
            while (cur <= bcastLong && count < 32) {
                val subBcast = cur + step - 1
                val f = if (splitPrefix >= 31) SecurityAuditor.longToIpv4(cur) else SecurityAuditor.longToIpv4(cur + 1)
                val l = if (splitPrefix >= 31) SecurityAuditor.longToIpv4(subBcast) else SecurityAuditor.longToIpv4(subBcast - 1)
                splits.add(
                    SubnetSplitItem(
                        cidr = "${SecurityAuditor.longToIpv4(cur)}/$splitPrefix",
                        range = "$f - $l",
                        broadcast = SecurityAuditor.longToIpv4(subBcast)
                    )
                )
                cur += step
                count++
            }
        }

        return SubnetCalcResult(
            input = clean,
            cidr = "${SecurityAuditor.longToIpv4(netLong)}/$prefix",
            network = SecurityAuditor.longToIpv4(netLong),
            broadcast = SecurityAuditor.longToIpv4(bcastLong),
            netmask = SecurityAuditor.longToIpv4(maskLong),
            wildcard = SecurityAuditor.longToIpv4(wildcardLong),
            prefix = prefix,
            firstUsable = firstUsable,
            lastUsable = lastUsable,
            usableHosts = usable,
            scope = scope,
            subnets = splits
        )
    }

    // -----------------------------------------------------------------------
    // Inspector HTTP / Certificado SSL-TLS
    // -----------------------------------------------------------------------

    suspend fun inspectHttpTls(rawTarget: String, timeoutMs: Int = 5000): HttpTlsResult = withContext(Dispatchers.IO) {
        val trimmed = rawTarget.trim()
        if (trimmed.isEmpty()) {
            return@withContext HttpTlsResult("", null, null, null, null, null, null, null, null, null, null, null, "Introduce una URL o host.")
        }
        val urlStr = if (trimmed.contains("://")) trimmed else "https://$trimmed"
        val uri = try {
            URI(urlStr)
        } catch (e: Exception) {
            return@withContext HttpTlsResult(urlStr, null, null, null, null, null, null, null, null, null, null, null, "URL inválida: ${e.message}")
        }
        val scheme = (uri.scheme ?: "https").lowercase()
        val host = uri.host ?: return@withContext HttpTlsResult(urlStr, null, null, null, null, null, null, null, null, null, null, null, "No se detectó hostname.")
        val port = if (uri.port > 0) uri.port else if (scheme == "https") 443 else 80
        val path = (uri.rawPath?.takeIf { it.isNotEmpty() } ?: "/") + (uri.rawQuery?.let { "?$it" } ?: "")

        val resolvedIp = try {
            val all = InetAddress.getAllByName(host)
            (all.firstOrNull { it is Inet4Address } ?: all.firstOrNull())?.hostAddress
        } catch (_: Exception) {
            null
        } ?: return@withContext HttpTlsResult(urlStr, null, null, null, null, null, null, null, null, null, null, null, "No se pudo resolver $host.")

        var tcpMs: Double? = null
        var tlsMs: Double? = null
        var ttfbMs: Double? = null
        var certCn: String? = null
        var certIssuer: String? = null
        var certNotAfter: String? = null
        var certDaysLeft: Long? = null

        try {
            val tTcp0 = System.nanoTime()
            val rawSock = Socket()
            rawSock.connect(InetSocketAddress(resolvedIp, port), timeoutMs)
            tcpMs = Math.round((System.nanoTime() - tTcp0) / 100_000.0) / 10.0

            val activeSock: Socket = if (scheme == "https") {
                val trustAll = arrayOf<TrustManager>(object : X509TrustManager {
                    override fun checkClientTrusted(c: Array<X509Certificate>, a: String) {}
                    override fun checkServerTrusted(c: Array<X509Certificate>, a: String) {}
                    override fun getAcceptedIssuers(): Array<X509Certificate> = emptyArray()
                })
                val ctx = SSLContext.getInstance("TLS")
                ctx.init(null, trustAll, SecureRandom())
                val tTls0 = System.nanoTime()
                val sslSock = ctx.socketFactory.createSocket(rawSock, host, port, true) as SSLSocket
                sslSock.soTimeout = timeoutMs
                sslSock.startHandshake()
                tlsMs = Math.round((System.nanoTime() - tTls0) / 100_000.0) / 10.0

                val peerCert = sslSock.session.peerCertificates.firstOrNull() as? X509Certificate
                if (peerCert != null) {
                    val subj = peerCert.subjectX500Principal.name
                    val iss = peerCert.issuerX500Principal.name
                    certCn = Regex("CN=([^,]+)").find(subj)?.groupValues?.get(1) ?: subj.take(60)
                    certIssuer = Regex("O=([^,]+)").find(iss)?.groupValues?.get(1)
                        ?: Regex("CN=([^,]+)").find(iss)?.groupValues?.get(1)
                        ?: iss.take(60)
                    val sdf = SimpleDateFormat("yyyy-MM-dd", Locale.US).apply { timeZone = TimeZone.getTimeZone("UTC") }
                    certNotAfter = sdf.format(peerCert.notAfter)
                    certDaysLeft = (peerCert.notAfter.time - Date().time) / 86_400_000L
                }
                sslSock
            } else {
                rawSock.soTimeout = timeoutMs
                rawSock
            }

            activeSock.use { sock ->
                val tReq0 = System.nanoTime()
                val req = "GET $path HTTP/1.1\r\nHost: $host\r\nUser-Agent: TheOtherSide-Android/0.7\r\nConnection: close\r\n\r\n"
                sock.getOutputStream().write(req.toByteArray(Charsets.US_ASCII))
                sock.getOutputStream().flush()

                val buf = ByteArray(8192)
                val n = sock.getInputStream().read(buf)
                ttfbMs = Math.round((System.nanoTime() - tReq0) / 100_000.0) / 10.0

                val respText = if (n > 0) String(buf, 0, n, Charsets.UTF_8) else ""
                val lines = respText.lines()
                val statusLine = lines.firstOrNull().orEmpty()
                val statusCode = Regex("HTTP/\\S+\\s+(\\d{3})").find(statusLine)?.groupValues?.get(1)?.toIntOrNull()
                val server = lines.firstOrNull { it.startsWith("Server:", ignoreCase = true) }?.substringAfter(":")?.trim()
                val title = TITLE_RE.find(respText)?.groupValues?.get(1)?.replace(Regex("\\s+"), " ")?.trim()?.take(80)

                HttpTlsResult(
                    url = urlStr,
                    resolvedIp = resolvedIp,
                    statusCode = statusCode,
                    server = server,
                    title = title,
                    tcpMs = tcpMs,
                    tlsMs = tlsMs,
                    ttfbMs = ttfbMs,
                    certCn = certCn,
                    certIssuer = certIssuer,
                    certNotAfter = certNotAfter,
                    certDaysLeft = certDaysLeft
                )
            }
        } catch (e: Exception) {
            HttpTlsResult(
                url = urlStr,
                resolvedIp = resolvedIp,
                statusCode = null,
                server = null,
                title = null,
                tcpMs = tcpMs,
                tlsMs = tlsMs,
                ttfbMs = ttfbMs,
                certCn = certCn,
                certIssuer = certIssuer,
                certNotAfter = certNotAfter,
                certDaysLeft = certDaysLeft,
                error = e.message ?: "Error de conexión"
            )
        }
    }

    // -----------------------------------------------------------------------
    // Wake-on-LAN (Magic Packet UDP de 102 bytes)
    // -----------------------------------------------------------------------

    fun buildMagicPacket(mac: String): ByteArray {
        val hex = mac.replace(Regex("[^0-9A-Fa-f]"), "")
        require(hex.length == 12) { "MAC inválida para Wake-on-LAN (se esperan 12 dígitos hex)." }
        val macBytes = ByteArray(6) { i -> hex.substring(i * 2, i * 2 + 2).toInt(16).toByte() }
        val packet = ByteArray(102)
        for (i in 0 until 6) packet[i] = 0xFF.toByte()
        for (rep in 0 until 16) {
            System.arraycopy(macBytes, 0, packet, 6 + rep * 6, 6)
        }
        return packet
    }

    suspend fun sendWakeOnLan(
        mac: String,
        broadcastIp: String = "255.255.255.255",
        port: Int = 9
    ): WolResult = withContext(Dispatchers.IO) {
        try {
            val packet = buildMagicPacket(mac)
            val norm = MacOuiLookup.normalizeMac(mac)?.first ?: mac.uppercase()
            val target = broadcastIp.trim().ifEmpty { "255.255.255.255" }
            DatagramSocket().use { sock ->
                sock.broadcast = true
                val addr = InetAddress.getByName(target)
                sock.send(DatagramPacket(packet, packet.size, addr, port))
            }
            WolResult(norm, target, port, true, "Magic Packet (102 B) enviado a $norm vía $target:$port.")
        } catch (e: Exception) {
            WolResult(mac, broadcastIp, port, false, "Error WoL: ${e.message}")
        }
    }

    // -----------------------------------------------------------------------
    // Descubrimiento Path-MTU (búsqueda binaria ICMP DF)
    // -----------------------------------------------------------------------

    fun classifyMtu(mtu: Int): Pair<Boolean, String> = when {
        mtu >= 1500 -> false to "MTU estándar Ethernet (1500 B) sin fragmentación en toda la ruta."
        mtu == 1492 -> true to "MTU 1492 B (PPPoE / fibra FTTH). MSS recomendado: 1452 B."
        mtu in 1400..1491 -> true to "MTU reducido ($mtu B): típico de WireGuard/GRE/VXLAN. MSS recomendado: ${mtu - 40} B."
        else -> true to "MTU bajo ($mtu B): típico de túnel IPSec/VPN o restricción. Fija TCP MSS = ${maxOf(536, mtu - 40)} B."
    }

    suspend fun discoverPathMtu(
        target: String,
        maxMtu: Int = 1500,
        probeFn: ((String, Int) -> Boolean)? = null
    ): PathMtuResult = withContext(Dispatchers.IO) {
        val clean = target.trim()
        val resolvedIp = try {
            val all = InetAddress.getAllByName(clean)
            (all.firstOrNull { it is Inet4Address } ?: all.firstOrNull())?.hostAddress
        } catch (_: Exception) {
            null
        } ?: return@withContext PathMtuResult(clean, null, null, null, null, "No se pudo resolver '$clean'.", true, 0, "DNS error")

        val prober: (String, Int) -> Boolean = probeFn ?: { ip, payload -> pingDfOnce(ip, payload) }
        var probes = 0

        probes++
        if (!prober(resolvedIp, 64)) {
            return@withContext PathMtuResult(
                clean, resolvedIp, null, null, null,
                "El destino no responde a ICMP ping básico (64 B).", true, probes, "Sin respuesta ICMP"
            )
        }

        val maxPayload = (maxMtu.coerceIn(576, 9000) - IP_ICMP_OVERHEAD)
        probes++
        val bestPayload = if (prober(resolvedIp, maxPayload)) {
            maxPayload
        } else {
            var lo = 64
            var hi = maxPayload - 1
            while (lo < hi) {
                val mid = (lo + hi + 1) / 2
                probes++
                if (prober(resolvedIp, mid)) lo = mid else hi = mid - 1
            }
            lo
        }

        val mtu = bestPayload + IP_ICMP_OVERHEAD
        val (isWarn, diag) = classifyMtu(mtu)
        PathMtuResult(
            target = clean,
            resolvedIp = resolvedIp,
            pathMtu = mtu,
            maxPayload = bestPayload,
            recommendedMss = maxOf(536, mtu - 40),
            diagnosis = diag,
            isWarning = isWarn,
            probesCount = probes
        )
    }

    private fun pingDfOnce(ip: String, payloadBytes: Int): Boolean {
        return try {
            val proc = ProcessBuilder("/system/bin/ping", "-c", "1", "-M", "do", "-s", payloadBytes.toString(), "-W", "1", ip)
                .redirectErrorStream(true)
                .start()
            val out = BufferedReader(InputStreamReader(proc.inputStream)).readText().lowercase()
            val code = proc.waitFor()
            code == 0 && !out.contains("frag needed") && !out.contains("message too long") && !out.contains("100% packet loss")
        } catch (_: Exception) {
            false
        }
    }
}
