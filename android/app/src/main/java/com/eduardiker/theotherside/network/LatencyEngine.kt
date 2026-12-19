package com.eduardiker.theotherside.network

import com.eduardiker.theotherside.model.PingSample
import com.eduardiker.theotherside.model.TracerouteHop
import com.eduardiker.theotherside.model.TracerouteResult
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.flow
import kotlinx.coroutines.flow.flowOn
import kotlinx.coroutines.isActive
import kotlinx.coroutines.withContext
import java.net.InetAddress
import java.util.concurrent.TimeUnit
import kotlin.math.abs
import kotlin.math.roundToInt

/**
 * Motor de Ping continuo (latencia, jitter, pérdida) y Traceroute / MTR usando `/system/bin/ping`
 * (compatible con Android estándar sin root).
 */
object LatencyEngine {
    private val SAFE_TARGET_RE = Regex("^[A-Za-z0-9._:\\-]+$")
    private val RTT_RE = Regex("""(?:time|tiempo)\s*[=<]\s*([0-9]+(?:[.,][0-9]+)?)\s*m?s""", RegexOption.IGNORE_CASE)
    private val TTL_RE = Regex("""ttl\s*=\s*(\d+)""", RegexOption.IGNORE_CASE)
    private val FROM_IP_RE = Regex("""(?:from|desde|de)\s+(?:[^\s(]+\s+\()?(\d{1,3}(?:\.\d{1,3}){3})\)?""", RegexOption.IGNORE_CASE)
    private val ANY_IP_RE = Regex("""\b(\d{1,3}(?:\.\d{1,3}){3})\b""")

    data class SinglePingOutcome(
        val success: Boolean,
        val rttMs: Double?,
        val ttl: Int?,
        val responderIp: String?,
        val error: String?
    )

    fun sanitizeTarget(raw: String): String {
        val cleaned = raw.trim()
        require(cleaned.isNotEmpty() && cleaned.length <= 253) { "Destino vacío o demasiado largo." }
        require(!cleaned.startsWith("-")) { "El destino no puede comenzar por '-'." }
        require(SAFE_TARGET_RE.matches(cleaned)) { "El destino contiene caracteres no permitidos." }
        return cleaned
    }

    fun parsePingOutput(output: String): SinglePingOutcome {
        val rtt = RTT_RE.find(output)?.groupValues?.get(1)?.replace(",", ".")?.toDoubleOrNull()
        val ttl = TTL_RE.find(output)?.groupValues?.get(1)?.toIntOrNull()
        var responderIp: String? = null

        for (line in output.lines()) {
            val low = line.lowercase()
            if (low.contains("bytes from") || low.contains("exceeded") || low.contains("reply from") || low.contains("respuesta desde")) {
                responderIp = FROM_IP_RE.find(line)?.groupValues?.get(1)
                    ?: ANY_IP_RE.find(line)?.groupValues?.get(1)
                if (responderIp != null) break
            }
        }

        val ok = rtt != null
        val err = if (!ok) {
            val low = output.lowercase()
            when {
                low.contains("unreachable") -> "Destino inaccesible"
                low.contains("unknown host") || low.contains("name or service") -> "No se pudo resolver DNS"
                else -> "Sin respuesta"
            }
        } else null

        return SinglePingOutcome(ok, rtt, ttl, responderIp, err)
    }

    suspend fun pingOnce(target: String, timeoutSec: Int = 2, ttl: Int? = null): SinglePingOutcome =
        withContext(Dispatchers.IO) {
            val clean = sanitizeTarget(target)
            val pingBin = if (java.io.File("/system/bin/ping").exists()) "/system/bin/ping" else "ping"
            val cmd = mutableListOf(pingBin, "-n", "-c", "1", "-W", timeoutSec.coerceIn(1, 5).toString())
            if (ttl != null) {
                cmd.add("-t")
                cmd.add(ttl.toString())
            }
            cmd.add(clean)

            val startNs = System.nanoTime()
            try {
                val proc = ProcessBuilder(cmd).redirectErrorStream(true).start()
                val finished = proc.waitFor((timeoutSec + 2).toLong(), TimeUnit.SECONDS)
                if (!finished) {
                    proc.destroyForcibly()
                    return@withContext SinglePingOutcome(false, null, null, null, "Timeout")
                }
                val out = proc.inputStream.bufferedReader().use { it.readText() }
                val elapsedMs = round2((System.nanoTime() - startNs) / 1_000_000.0)
                val parsed = parsePingOutput(out)

                if (!parsed.success && ttl != null && parsed.responderIp != null) {
                    return@withContext SinglePingOutcome(false, elapsedMs, parsed.ttl, parsed.responderIp, null)
                }
                if (parsed.success) {
                    return@withContext parsed.copy(rttMs = round2(parsed.rttMs ?: elapsedMs))
                }
                parsed
            } catch (e: Exception) {
                SinglePingOutcome(false, null, null, null, e.message ?: "Error ejecutando ping")
            }
        }

    fun streamPing(target: String, intervalMs: Long = 1000L): Flow<PingSample> = flow {
        val clean = sanitizeTarget(target)
        var resolvedIp: String? = try {
            InetAddress.getByName(clean).hostAddress
        } catch (_: Exception) {
            null
        }

        var sent = 0
        var received = 0
        val rtts = mutableListOf<Double>()
        val diffs = mutableListOf<Double>()
        var lastRtt: Double? = null

        while (currentCoroutineContext().isActive) {
            val seq = sent + 1
            val t0 = System.currentTimeMillis()
            val res = pingOnce(clean, timeoutSec = 2)
            sent++

            if (res.success && res.rttMs != null) {
                received++
                rtts.add(res.rttMs)
                lastRtt?.let { prev -> diffs.add(abs(res.rttMs - prev)) }
                lastRtt = res.rttMs
                if (resolvedIp == null && res.responderIp != null) {
                    resolvedIp = res.responderIp
                }
            }

            val lossPct = round1(((sent - received).toDouble() / sent.toDouble()) * 100.0)
            val minMs = rtts.minOrNull()?.let { round2(it) }
            val avgMs = if (rtts.isNotEmpty()) round2(rtts.average()) else null
            val maxMs = rtts.maxOrNull()?.let { round2(it) }
            val jitterMs = when {
                diffs.isNotEmpty() -> round2(diffs.average())
                rtts.size == 1 -> 0.0
                else -> null
            }

            emit(
                PingSample(
                    seq = seq,
                    target = clean,
                    resolvedIp = resolvedIp,
                    success = res.success,
                    rttMs = res.rttMs,
                    ttl = res.ttl,
                    sent = sent,
                    received = received,
                    lossPct = lossPct,
                    minMs = minMs,
                    avgMs = avgMs,
                    maxMs = maxMs,
                    jitterMs = jitterMs,
                    error = res.error
                )
            )

            val elapsed = System.currentTimeMillis() - t0
            val waitMs = (intervalMs - elapsed).coerceAtLeast(100L)
            delay(waitMs)
        }
    }.flowOn(Dispatchers.IO)

    suspend fun runTraceroute(
        target: String,
        maxHops: Int = 15,
        probesPerHop: Int = 2,
        onHopProgress: ((TracerouteHop) -> Unit)? = null
    ): TracerouteResult = withContext(Dispatchers.IO) {
        val clean = sanitizeTarget(target)
        val resolvedIp = try {
            InetAddress.getByName(clean).hostAddress
        } catch (_: Exception) {
            null
        } ?: return@withContext TracerouteResult(
            target = clean,
            resolvedIp = null,
            reached = false,
            hops = emptyList(),
            warnings = listOf("No se pudo resolver '$clean' a una dirección IPv4.")
        )

        val hops = mutableListOf<TracerouteHop>()
        val warnings = mutableListOf<String>()
        var consecutiveTimeouts = 0
        var reached = false

        for (ttl in 1..maxHops.coerceIn(1, 30)) {
            if (!currentCoroutineContext().isActive) break
            var hopIp: String? = null
            val rtts = mutableListOf<Double>()
            var reachedHere = false

            repeat(probesPerHop.coerceIn(1, 4)) {
                val res = pingOnce(resolvedIp, timeoutSec = 1, ttl = ttl)
                if (res.responderIp != null) hopIp = res.responderIp
                if (res.rttMs != null && (res.success || res.responderIp != null)) {
                    rtts.add(res.rttMs)
                }
                if (res.success && (res.responderIp == resolvedIp || res.responderIp == null)) {
                    hopIp = resolvedIp
                    reachedHere = true
                }
            }

            val received = rtts.size
            val lossPct = round1(((probesPerHop - received).toDouble() / probesPerHop.toDouble()) * 100.0)
            val diffs = (1 until rtts.size).map { i -> abs(rtts[i] - rtts[i - 1]) }
            val jitter = when {
                diffs.isNotEmpty() -> round2(diffs.average())
                received == 1 -> 0.0
                else -> null
            }

            val hostname = hopIp?.let { ip ->
                try {
                    val h = InetAddress.getByName(ip).canonicalHostName
                    if (h != ip) h else null
                } catch (_: Exception) {
                    null
                }
            }

            val hop = TracerouteHop(
                hop = ttl,
                ip = hopIp,
                hostname = hostname,
                sent = probesPerHop,
                received = received,
                lossPct = lossPct,
                lastMs = rtts.lastOrNull()?.let { round2(it) },
                avgMs = if (rtts.isNotEmpty()) round2(rtts.average()) else null,
                minMs = rtts.minOrNull()?.let { round2(it) },
                maxMs = rtts.maxOrNull()?.let { round2(it) },
                jitterMs = jitter,
                isTimeout = hopIp == null
            )
            hops.add(hop)
            onHopProgress?.invoke(hop)

            if (reachedHere || hopIp == resolvedIp) {
                reached = true
                break
            }
            if (hopIp == null) {
                consecutiveTimeouts++
                if (consecutiveTimeouts >= 4) {
                    warnings.add("Trazado detenido tras 4 saltos consecutivos sin respuesta ICMP.")
                    break
                }
            } else {
                consecutiveTimeouts = 0
            }
        }

        TracerouteResult(
            target = clean,
            resolvedIp = resolvedIp,
            reached = reached,
            hops = hops,
            warnings = warnings
        )
    }

    private fun round1(v: Double): Double = (v * 10.0).roundToInt() / 10.0
    private fun round2(v: Double): Double = (v * 100.0).roundToInt() / 100.0
}
