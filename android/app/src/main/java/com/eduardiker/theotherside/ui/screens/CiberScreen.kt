package com.eduardiker.theotherside.ui.screens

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
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.FilterChip
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalClipboardManager
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import com.eduardiker.theotherside.model.HostSecurityAudit
import com.eduardiker.theotherside.model.RiskLevel
import com.eduardiker.theotherside.model.SecurityFinding
import com.eduardiker.theotherside.ui.UiState
import com.eduardiker.theotherside.ui.theme.SignalFault
import com.eduardiker.theotherside.ui.theme.SignalFaultContainer
import com.eduardiker.theotherside.ui.theme.SignalOk
import com.eduardiker.theotherside.ui.theme.SignalOkContainer
import com.eduardiker.theotherside.ui.theme.SignalWarn
import com.eduardiker.theotherside.ui.theme.SignalWarnContainer

fun riskColor(level: RiskLevel): Color = when (level) {
    RiskLevel.CRITICO, RiskLevel.ALTO -> SignalFault
    RiskLevel.MEDIO -> SignalWarn
    RiskLevel.BAJO -> Color(0xFF0284C7)
    RiskLevel.INFO -> Color(0xFF64748B)
    RiskLevel.OK -> SignalOk
}

fun riskContainer(level: RiskLevel): Color = when (level) {
    RiskLevel.CRITICO, RiskLevel.ALTO -> SignalFaultContainer
    RiskLevel.MEDIO -> SignalWarnContainer
    RiskLevel.OK -> SignalOkContainer
    else -> Color(0xFFE2E8F0)
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
fun CiberScreen(
    state: UiState,
    onModeChange: (Boolean) -> Unit, // false = host, true = lan
    onTargetChange: (String) -> Unit,
    onCheckSnmpChange: (Boolean) -> Unit,
    onRunAudit: () -> Unit,
    onAuditSingleHost: (String) -> Unit,
    onPingHost: (String) -> Unit
) {
    val clipboard = LocalClipboardManager.current

    LazyColumn(
        modifier = Modifier
            .fillMaxSize()
            .padding(horizontal = 14.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        item { Spacer(Modifier.height(4.dp)) }

        item {
            Card(
                colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
                modifier = Modifier.fillMaxWidth()
            ) {
                Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                    Text(
                        text = "Ciber / Auditoría Defensiva",
                        style = MaterialTheme.typography.titleMedium,
                        fontWeight = FontWeight.Bold
                    )
                    Text(
                        text = "Detecta puertos de riesgo (Telnet, FTP, SMB, RDP, VNC, Docker, BD, Winbox), SSHv1 y SNMP por defecto (public/private). Usar solo en redes propias o autorizadas.",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )

                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        FilterChip(
                            selected = !state.ciberLanMode,
                            onClick = { onModeChange(false) },
                            label = { Text("1 Equipo (IP)") }
                        )
                        FilterChip(
                            selected = state.ciberLanMode,
                            onClick = { onModeChange(true) },
                            label = { Text("Red LAN (/24 o IPs)") }
                        )
                    }

                    OutlinedTextField(
                        value = state.ciberTarget,
                        onValueChange = onTargetChange,
                        label = {
                            Text(
                                if (state.ciberLanMode) "Subred (/24), rango (.1-50) o IPs"
                                else "IP o host a auditar"
                            )
                        },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth()
                    )

                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Text(
                            text = "Comprobar SNMP por defecto (public/private)",
                            style = MaterialTheme.typography.bodySmall,
                            modifier = Modifier.weight(1f)
                        )
                        Switch(
                            checked = state.ciberCheckSnmp,
                            onCheckedChange = onCheckSnmpChange
                        )
                    }

                    Button(
                        onClick = onRunAudit,
                        enabled = !state.isAuditingCiber && state.ciberTarget.isNotBlank(),
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Text(
                            if (state.isAuditingCiber) "Auditando..."
                            else if (state.ciberLanMode) "Auditar exposición LAN"
                            else "Auditar equipo"
                        )
                    }

                    if (state.isAuditingCiber) {
                        if (state.ciberLanMode && state.ciberProgress > 0f) {
                            LinearProgressIndicator(
                                progress = { state.ciberProgress },
                                modifier = Modifier.fillMaxWidth()
                            )
                        } else {
                            LinearProgressIndicator(modifier = Modifier.fillMaxWidth())
                        }
                    }
                }
            }
        }

        // Resultado auditoría de 1 equipo
        if (!state.ciberLanMode && state.ciberHostResult != null) {
            val res = state.ciberHostResult
            item {
                HostRiskBanner(res)
            }
            res.hardeningSnippet?.let { snippet ->
                item {
                    HardeningCard(
                        title = "Bastionado rápido recomendado",
                        snippet = snippet,
                        onCopy = { clipboard.setText(AnnotatedString(snippet)) }
                    )
                }
            }
            if (res.findings.isEmpty() && res.error == null) {
                item {
                    Card(colors = CardDefaults.cardColors(containerColor = SignalOkContainer), modifier = Modifier.fillMaxWidth()) {
                        Text(
                            text = "Sin hallazgos: no se detectaron puertos de riesgo ni comunidades SNMP por defecto.",
                            color = SignalOk,
                            modifier = Modifier.padding(16.dp),
                            fontWeight = FontWeight.Medium
                        )
                    }
                }
            } else {
                items(res.findings) { finding ->
                    FindingCard(finding)
                }
            }
        }

        // Resultado auditoría de red LAN
        if (state.ciberLanMode && state.ciberLanResult != null) {
            val lan = state.ciberLanResult
            val critCount = lan.hosts.count { it.overallRisk == RiskLevel.CRITICO }
            val highCount = lan.hosts.count { it.overallRisk == RiskLevel.ALTO }
            val medCount = lan.hosts.count { it.overallRisk == RiskLevel.MEDIO }

            item {
                Card(
                    colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                        Text(
                            text = "Exposición LAN: ${lan.scope}",
                            style = MaterialTheme.typography.titleSmall,
                            fontWeight = FontWeight.Bold
                        )
                        Text(
                            text = "Analizados: ${lan.hostsChecked} · Con hallazgos: ${lan.hosts.size} · ${lan.durationMs} ms",
                            style = MaterialTheme.typography.bodySmall,
                            fontFamily = FontFamily.Monospace,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                        FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                            RiskPill("CRITICO: $critCount", RiskLevel.CRITICO)
                            RiskPill("ALTO: $highCount", RiskLevel.ALTO)
                            RiskPill("MEDIO: $medCount", RiskLevel.MEDIO)
                        }
                    }
                }
            }

            lan.hardeningSnippet?.let { snippet ->
                item {
                    HardeningCard(
                        title = "Sugerencia de bastionado automático",
                        snippet = snippet,
                        onCopy = { clipboard.setText(AnnotatedString(snippet)) }
                    )
                }
            }

            if (lan.hosts.isEmpty()) {
                item {
                    Card(colors = CardDefaults.cardColors(containerColor = SignalOkContainer), modifier = Modifier.fillMaxWidth()) {
                        Text(
                            text = "Ningún equipo analizado expuso servicios de riesgo ni SNMP por defecto.",
                            color = SignalOk,
                            modifier = Modifier.padding(16.dp),
                            fontWeight = FontWeight.Medium
                        )
                    }
                }
            } else {
                items(lan.hosts, key = { it.resolvedIp ?: it.target }) { host ->
                    LanExposedHostCard(
                        host = host,
                        onAuditDetail = { onAuditSingleHost(host.resolvedIp ?: host.target) },
                        onPing = { onPingHost(host.resolvedIp ?: host.target) }
                    )
                }
            }
        }

        item { Spacer(Modifier.height(16.dp)) }
    }
}

@Composable
private fun HostRiskBanner(res: HostSecurityAudit) {
    val col = riskColor(res.overallRisk)
    Card(
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
        modifier = Modifier.fillMaxWidth()
    ) {
        Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Column(modifier = Modifier.weight(1f)) {
                    Text(
                        text = res.resolvedIp ?: res.target,
                        style = MaterialTheme.typography.titleMedium,
                        fontFamily = FontFamily.Monospace,
                        fontWeight = FontWeight.Bold
                    )
                    Text(
                        text = "${res.findings.size} hallazgo(s) · ${res.durationMs} ms",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }
                RiskPill("${res.overallRisk.label} (${res.riskScore}/100)", res.overallRisk)
            }
            res.error?.let {
                Text(it, color = SignalFault, style = MaterialTheme.typography.bodySmall)
            }
            if (col == SignalFault) {
                Text(
                    text = "Se recomienda bastionado prioritario en los servicios marcados como CRITICO / ALTO.",
                    style = MaterialTheme.typography.bodySmall,
                    color = col
                )
            }
        }
    }
}

@Composable
private fun FindingCard(f: SecurityFinding) {
    Card(
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
        modifier = Modifier.fillMaxWidth()
    ) {
        Column(Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Text(
                    text = "${f.port}/${f.protocol.lowercase()} · ${f.service}",
                    fontWeight = FontWeight.Bold,
                    fontFamily = FontFamily.Monospace,
                    style = MaterialTheme.typography.bodyMedium
                )
                RiskPill(f.severity.label, f.severity)
            }
            f.evidence?.let {
                Text(
                    text = it,
                    style = MaterialTheme.typography.bodySmall,
                    fontFamily = FontFamily.Monospace,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
            }
            Text(text = f.reason, style = MaterialTheme.typography.bodySmall)
            HorizontalDivider(color = MaterialTheme.colorScheme.outline)
            Text(
                text = "Recomendación: ${f.remediation}",
                style = MaterialTheme.typography.bodySmall,
                color = SignalOk,
                fontWeight = FontWeight.Medium
            )
        }
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun LanExposedHostCard(
    host: HostSecurityAudit,
    onAuditDetail: () -> Unit,
    onPing: () -> Unit
) {
    Card(
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
        modifier = Modifier.fillMaxWidth()
    ) {
        Column(Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Text(
                    text = host.resolvedIp ?: host.target,
                    fontFamily = FontFamily.Monospace,
                    fontWeight = FontWeight.Bold,
                    style = MaterialTheme.typography.titleSmall
                )
                RiskPill(host.overallRisk.label, host.overallRisk)
            }
            val svcs = host.findings.joinToString(", ") { "${it.service}(${it.port}/${it.protocol.lowercase()})" }
            Text(
                text = svcs,
                style = MaterialTheme.typography.bodySmall,
                fontFamily = FontFamily.Monospace
            )
            FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                AssistChip(onClick = onAuditDetail, label = { Text("Ver recomendaciones") })
                AssistChip(onClick = onPing, label = { Text("Ping") })
            }
        }
    }
}

@Composable
private fun HardeningCard(title: String, snippet: String, onCopy: () -> Unit) {
    Card(
        colors = CardDefaults.cardColors(containerColor = SignalWarnContainer),
        modifier = Modifier.fillMaxWidth()
    ) {
        Column(Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Text(title, fontWeight = FontWeight.Bold, color = SignalWarn, style = MaterialTheme.typography.labelLarge)
                AssistChip(onClick = onCopy, label = { Text("Copiar") })
            }
            Text(
                text = snippet,
                fontFamily = FontFamily.Monospace,
                style = MaterialTheme.typography.bodySmall,
                color = Color(0xFF1E293B)
            )
        }
    }
}

@Composable
fun RiskPill(text: String, level: RiskLevel) {
    Surface(
        color = riskContainer(level),
        shape = MaterialTheme.shapes.small
    ) {
        Text(
            text = text,
            color = riskColor(level),
            style = MaterialTheme.typography.labelSmall,
            fontWeight = FontWeight.Bold,
            fontFamily = FontFamily.Monospace,
            modifier = Modifier.padding(horizontal = 8.dp, vertical = 3.dp)
        )
    }
}
