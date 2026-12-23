package com.eduardiker.theotherside.ui.screens

import androidx.compose.foundation.Canvas
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material3.AssistChip
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.PathEffect
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.StrokeJoin
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import com.eduardiker.theotherside.model.PingSample
import com.eduardiker.theotherside.ui.UiState
import com.eduardiker.theotherside.ui.theme.SignalFault
import com.eduardiker.theotherside.ui.theme.SignalOk
import com.eduardiker.theotherside.ui.theme.SignalWarn
import kotlin.math.ceil

@OptIn(ExperimentalLayoutApi::class)
@Composable
fun LatencyScreen(
    state: UiState,
    onPingTargetChange: (String) -> Unit,
    onTogglePing: () -> Unit,
    onQuickPing: (String) -> Unit,
    onMtrTargetChange: (String) -> Unit,
    onRunMtr: () -> Unit,
    onMtuTargetChange: (String) -> Unit,
    onRunPathMtu: () -> Unit
) {
    val lastSample = state.pingSamples.lastOrNull()
    val gateway = state.linkInfo?.gateway

    LazyColumn(
        modifier = Modifier
            .fillMaxSize()
            .padding(horizontal = 14.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        item { Spacer(Modifier.height(4.dp)) }

        // Monitor de Ping continuo + gráfica Canvas
        item {
            Card(
                colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
                modifier = Modifier.fillMaxWidth()
            ) {
                Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                    Text(
                        text = "Monitor de latencia y jitter en vivo",
                        style = MaterialTheme.typography.titleMedium,
                        fontWeight = FontWeight.Bold
                    )

                    FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        if (!gateway.isNullOrBlank()) {
                            AssistChip(onClick = { onQuickPing(gateway) }, label = { Text("GW $gateway") })
                        }
                        AssistChip(onClick = { onQuickPing("1.1.1.1") }, label = { Text("1.1.1.1") })
                        AssistChip(onClick = { onQuickPing("8.8.8.8") }, label = { Text("8.8.8.8") })
                    }

                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        OutlinedTextField(
                            value = state.pingTarget,
                            onValueChange = onPingTargetChange,
                            label = { Text("Destino") },
                            singleLine = true,
                            modifier = Modifier.weight(1f)
                        )
                        Button(
                            onClick = onTogglePing,
                            colors = if (state.isPinging) {
                                ButtonDefaults.buttonColors(containerColor = SignalFault)
                            } else {
                                ButtonDefaults.buttonColors()
                            }
                        ) {
                            Text(if (state.isPinging) "Detener" else "Iniciar")
                        }
                    }

                    state.pingError?.let {
                        Text(it, color = SignalFault, style = MaterialTheme.typography.bodySmall)
                    }

                    Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
                        MiniStat("Último", lastSample?.rttMs?.let { "$it ms" } ?: if (lastSample?.success == false) "Pérdida" else "—")
                        MiniStat("Media", lastSample?.avgMs?.let { "$it ms" } ?: "—")
                        MiniStat("Jitter", lastSample?.jitterMs?.let { "$it ms" } ?: "—")
                        MiniStat(
                            "Pérdida",
                            lastSample?.let { "${it.lossPct}%" } ?: "0%",
                            color = when {
                                (lastSample?.lossPct ?: 0.0) > 5.0 -> SignalFault
                                (lastSample?.lossPct ?: 0.0) > 0.0 -> SignalWarn
                                else -> SignalOk
                            }
                        )
                    }

                    PingLiveCanvas(
                        samples = state.pingSamples,
                        modifier = Modifier
                            .fillMaxWidth()
                            .height(155.dp)
                    )
                }
            }
        }

        // Traceroute / MTR
        item {
            Card(
                colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
                modifier = Modifier.fillMaxWidth()
            ) {
                Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                    Text(
                        text = "Traceroute / MTR (saltos de red)",
                        style = MaterialTheme.typography.titleMedium,
                        fontWeight = FontWeight.Bold
                    )
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        OutlinedTextField(
                            value = state.mtrTarget,
                            onValueChange = onMtrTargetChange,
                            label = { Text("IP o dominio") },
                            singleLine = true,
                            modifier = Modifier.weight(1f)
                        )
                        Button(onClick = onRunMtr, enabled = !state.isTracingMtr) {
                            Text(if (state.isTracingMtr) "Trazando..." else "Trazar")
                        }
                    }
                    if (state.isTracingMtr) {
                        LinearProgressIndicator(modifier = Modifier.fillMaxWidth())
                    }
                    state.mtrResult?.warnings?.forEach { w ->
                        Text(w, style = MaterialTheme.typography.bodySmall, color = SignalWarn)
                    }
                }
            }
        }

        items(state.mtrLiveHops, key = { it.hop }) { hop ->
            Card(
                colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
                modifier = Modifier.fillMaxWidth()
            ) {
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(horizontal = 14.dp, vertical = 10.dp),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Column(Modifier.weight(1f)) {
                        Text(
                            text = "#${hop.hop}  ${hop.ip ?: "* * *"}",
                            fontFamily = FontFamily.Monospace,
                            fontWeight = FontWeight.Bold
                        )
                        if (!hop.hostname.isNullOrBlank()) {
                            Text(
                                text = hop.hostname,
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                        }
                    }
                    Column(horizontalAlignment = Alignment.End) {
                        Text(
                            text = hop.avgMs?.let { "$it ms" } ?: "Timeout",
                            fontFamily = FontFamily.Monospace,
                            fontWeight = FontWeight.Bold,
                            color = if (hop.isTimeout) SignalFault else SignalOk
                        )
                        Text(
                            text = "Pérdida ${hop.lossPct}% · Jitter ${hop.jitterMs ?: "—"} ms",
                            fontFamily = FontFamily.Monospace,
                            style = MaterialTheme.typography.labelSmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    }
                }
            }
        }

        // Descubrimiento Path-MTU (VPN / Fragmentación)
        item {
            Card(
                colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
                modifier = Modifier.fillMaxWidth()
            ) {
                Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                    Text(
                        text = "Descubrimiento Path-MTU (VPN / PPPoE)",
                        style = MaterialTheme.typography.titleMedium,
                        fontWeight = FontWeight.Bold
                    )
                    Text(
                        text = "Búsqueda binaria ICMP con bit DF para hallar el MTU máximo sin fragmentar y el TCP MSS recomendado.",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        OutlinedTextField(
                            value = state.mtuTarget,
                            onValueChange = onMtuTargetChange,
                            label = { Text("Destino MTU") },
                            singleLine = true,
                            modifier = Modifier.weight(1f)
                        )
                        Button(
                            onClick = onRunPathMtu,
                            enabled = !state.isCheckingMtu && state.mtuTarget.isNotBlank()
                        ) {
                            Text(if (state.isCheckingMtu) "Midiendo..." else "Medir MTU")
                        }
                    }
                    if (state.isCheckingMtu) LinearProgressIndicator(modifier = Modifier.fillMaxWidth())
                    state.pathMtuResult?.let { m ->
                        val col = when {
                            m.error != null -> SignalFault
                            m.isWarning -> SignalWarn
                            else -> SignalOk
                        }
                        if (m.pathMtu != null) {
                            Text(
                                text = "Path-MTU: ${m.pathMtu} B  ·  Payload: ${m.maxPayload} B  ·  MSS rec.: ${m.recommendedMss} B (${m.probesCount} sondas)",
                                fontFamily = FontFamily.Monospace,
                                fontWeight = FontWeight.Bold,
                                color = col,
                                style = MaterialTheme.typography.bodySmall
                            )
                        }
                        Text(
                            text = m.diagnosis,
                            style = MaterialTheme.typography.bodySmall,
                            color = if (m.error != null) SignalFault else MaterialTheme.colorScheme.onSurface
                        )
                    }
                }
            }
        }

        item { Spacer(Modifier.height(16.dp)) }
    }
}

@Composable
private fun MiniStat(
    label: String,
    value: String,
    color: androidx.compose.ui.graphics.Color = MaterialTheme.colorScheme.onSurface
) {
    Column {
        Text(label.uppercase(), style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
        Text(value, fontFamily = FontFamily.Monospace, fontWeight = FontWeight.Bold, color = color)
    }
}

@Composable
private fun PingLiveCanvas(samples: List<PingSample>, modifier: Modifier = Modifier) {
    val lineColor = MaterialTheme.colorScheme.primary
    val gridColor = MaterialTheme.colorScheme.outline

    Canvas(modifier = modifier) {
        val w = size.width
        val h = size.height
        val pad = 12f
        val plotW = (w - pad * 2).coerceAtLeast(10f)
        val plotH = (h - pad * 2).coerceAtLeast(10f)

        // Líneas guía horizontales
        for (i in 0..3) {
            val y = pad + (plotH * i / 3f)
            drawLine(gridColor, Offset(pad, y), Offset(w - pad, y), strokeWidth = 1f)
        }

        if (samples.isEmpty()) return@Canvas

        val rtts = samples.mapNotNull { if (it.success) it.rttMs else null }
        val maxVal = (rtts.maxOrNull()?.let { ceil(it * 1.25).coerceAtLeast(10.0) } ?: 50.0).toFloat()
        val denom = (samples.size - 1).coerceAtLeast(1)

        fun xFor(i: Int) = pad + (i.toFloat() / denom.toFloat()) * plotW
        fun yFor(ms: Double) = pad + plotH - ((ms.toFloat() / maxVal).coerceIn(0f, 1f) * plotH)

        // Línea de media punteada
        samples.lastOrNull()?.avgMs?.let { avg ->
            val yAvg = yFor(avg)
            drawLine(
                color = SignalOk,
                start = Offset(pad, yAvg),
                end = Offset(w - pad, yAvg),
                strokeWidth = 2f,
                pathEffect = PathEffect.dashPathEffect(floatArrayOf(10f, 8f))
            )
        }

        val path = Path()
        var started = false
        samples.forEachIndexed { idx, s ->
            val x = xFor(idx)
            if (!s.success || s.rttMs == null) {
                started = false
                drawLine(SignalFault.copy(alpha = 0.45f), Offset(x, pad), Offset(x, pad + plotH), strokeWidth = 6f)
            } else {
                val y = yFor(s.rttMs)
                if (!started) {
                    path.moveTo(x, y)
                    started = true
                } else {
                    path.lineTo(x, y)
                }
                drawCircle(lineColor, radius = 4f, center = Offset(x, y))
            }
        }

        drawPath(
            path = path,
            color = lineColor,
            style = Stroke(width = 4f, cap = StrokeCap.Round, join = StrokeJoin.Round)
        )
    }
}
