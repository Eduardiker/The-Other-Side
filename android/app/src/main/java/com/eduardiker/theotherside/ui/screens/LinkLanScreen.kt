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
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import com.eduardiker.theotherside.model.LanHost
import com.eduardiker.theotherside.ui.UiState
import com.eduardiker.theotherside.ui.theme.SignalFault
import com.eduardiker.theotherside.ui.theme.SignalOk
import com.eduardiker.theotherside.ui.theme.SignalOkContainer

@OptIn(ExperimentalLayoutApi::class)
@Composable
fun LinkLanScreen(
    state: UiState,
    onRefreshLink: () -> Unit,
    onLanScopeChange: (String) -> Unit,
    onLanSnmpCommunityChange: (String) -> Unit,
    onStartLanScan: () -> Unit,
    onFilterChange: (String) -> Unit,
    onPingHost: (String) -> Unit,
    onAuditHost: (String) -> Unit,
    onTraceSnmpTarget: (String) -> Unit,
    onUseAsSwitchSeed: (String) -> Unit
) {
    val link = state.linkInfo
    val filteredHosts = state.lanHosts.filter { h ->
        val q = state.lanFilter.trim().lowercase()
        q.isEmpty() ||
            h.ip.lowercase().contains(q) ||
            (h.displayName?.lowercase()?.contains(q) == true) ||
            (h.mac?.lowercase()?.contains(q) == true) ||
            (h.vendor?.lowercase()?.contains(q) == true) ||
            h.deviceType.lowercase().contains(q) ||
            h.risk.label.lowercase().contains(q)
    }

    LazyColumn(
        modifier = Modifier
            .fillMaxSize()
            .padding(horizontal = 14.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        item { Spacer(Modifier.height(4.dp)) }

        // Tarjeta de Enlace Activo (Ethernet USB-C / Wi-Fi)
        item {
            Card(
                colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
                modifier = Modifier.fillMaxWidth()
            ) {
                Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Column {
                            Text(
                                text = link?.transportType ?: "Sin enlace",
                                style = MaterialTheme.typography.titleMedium,
                                fontWeight = FontWeight.Bold
                            )
                            Text(
                                text = if (link?.isConnected == true) "ENLACE ACTIVO · ${link.interfaceName ?: "—"}" else "Desconectado",
                                style = MaterialTheme.typography.labelMedium,
                                color = if (link?.isConnected == true) SignalOk else SignalFault,
                                fontFamily = FontFamily.Monospace
                            )
                        }
                        OutlinedButton(onClick = onRefreshLink) {
                            Text("Refrescar")
                        }
                    }

                    HorizontalDivider(color = MaterialTheme.colorScheme.outline)

                    Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                        MetricColumn("IPv4 / Subred", link?.ipv4 ?: "—", link?.subnetCidr ?: "—", Modifier.weight(1f))
                        MetricColumn("Gateway", link?.gateway ?: "—", "MTU ${link?.mtu ?: "—"}", Modifier.weight(1f))
                    }

                    Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                        val speedLabel = when {
                            link?.wifiLinkSpeedMbps != null -> "${link.wifiLinkSpeedMbps} Mbps (${link.wifiRssiDbm ?: "—"} dBm)"
                            link?.downstreamKbps != null -> "${link.downstreamKbps / 1000} Mbps est."
                            else -> "—"
                        }
                        MetricColumn("Velocidad / Señal", speedLabel, link?.wifiFrequencyMhz?.let { "$it MHz" } ?: "Enlace local", Modifier.weight(1f))
                        MetricColumn("DNS", link?.dnsServers?.firstOrNull() ?: "—", link?.dnsServers?.drop(1)?.joinToString(", ") ?: "", Modifier.weight(1f))
                    }

                    if (!link?.gateway.isNullOrBlank()) {
                        FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                            AssistChip(
                                onClick = { onPingHost(link!!.gateway!!) },
                                label = { Text("Ping a GW ${link!!.gateway}") }
                            )
                            AssistChip(
                                onClick = { onAuditHost(link!!.gateway!!) },
                                label = { Text("Auditar GW") }
                            )
                            AssistChip(
                                onClick = { onUseAsSwitchSeed(link!!.gateway!!) },
                                label = { Text("Usar GW en SNMP") }
                            )
                        }
                    }

                    link?.hints?.forEach { hint ->
                        Surface(
                            color = MaterialTheme.colorScheme.surfaceVariant,
                            shape = MaterialTheme.shapes.small,
                            modifier = Modifier.fillMaxWidth()
                        ) {
                            Text(
                                text = hint,
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                                modifier = Modifier.padding(10.dp)
                            )
                        }
                    }
                }
            }
        }

        // Controles del Perfilador Masivo / Escáner LAN 360°
        item {
            Card(
                colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
                modifier = Modifier.fillMaxWidth()
            ) {
                Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Column(Modifier.weight(1f)) {
                            Text(
                                text = "Perfilador Masivo LAN (360°)",
                                style = MaterialTheme.typography.titleMedium,
                                fontWeight = FontWeight.Bold
                            )
                            Text(
                                text = "${state.lanHosts.size} equipos · NetBIOS + SNMP + 15 puertos + riesgo",
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                        }
                        Button(
                            onClick = onStartLanScan,
                            enabled = !state.isScanningLan && (state.lanScopeInput.isNotBlank() || link?.ipv4 != null)
                        ) {
                            Text(if (state.isScanningLan) "Perfilando..." else "Analizar")
                        }
                    }

                    Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        OutlinedTextField(
                            value = state.lanScopeInput,
                            onValueChange = onLanScopeChange,
                            label = { Text("CIDR (/24), rango (.1-50) o IPs") },
                            singleLine = true,
                            modifier = Modifier.weight(1.7f)
                        )
                        OutlinedTextField(
                            value = state.lanSnmpCommunity,
                            onValueChange = onLanSnmpCommunityChange,
                            label = { Text("SNMP") },
                            singleLine = true,
                            modifier = Modifier.weight(0.9f)
                        )
                    }

                    if (state.isScanningLan) {
                        LinearProgressIndicator(
                            progress = { state.lanScanProgress },
                            modifier = Modifier.fillMaxWidth()
                        )
                    }

                    if (state.lanHosts.isNotEmpty()) {
                        OutlinedTextField(
                            value = state.lanFilter,
                            onValueChange = onFilterChange,
                            label = { Text("Filtrar IP, nombre, tipo, MAC, fabricante o CRITICO") },
                            singleLine = true,
                            modifier = Modifier.fillMaxWidth()
                        )
                    }
                }
            }
        }

        // Lista de hosts descubiertos
        items(filteredHosts, key = { it.ip }) { host ->
            LanHostCard(
                host = host,
                onPing = { onPingHost(host.ip) },
                onAudit = { onAuditHost(host.ip) },
                onTraceSnmp = { onTraceSnmpTarget(host.mac ?: host.ip) },
                onUseAsSwitch = { onUseAsSwitchSeed(host.ip) }
            )
        }

        item { Spacer(Modifier.height(16.dp)) }
    }
}

@Composable
private fun MetricColumn(label: String, value: String, sub: String, modifier: Modifier = Modifier) {
    Column(modifier = modifier, verticalArrangement = Arrangement.spacedBy(2.dp)) {
        Text(label.uppercase(), style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
        Text(value, style = MaterialTheme.typography.bodyMedium, fontWeight = FontWeight.Bold, fontFamily = FontFamily.Monospace)
        if (sub.isNotBlank()) {
            Text(sub, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant, fontFamily = FontFamily.Monospace)
        }
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun LanHostCard(
    host: LanHost,
    onPing: () -> Unit,
    onAudit: () -> Unit,
    onTraceSnmp: () -> Unit,
    onUseAsSwitch: () -> Unit
) {
    Card(
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
        modifier = Modifier.fillMaxWidth()
    ) {
        Column(Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(5.dp)) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Row(horizontalArrangement = Arrangement.spacedBy(6.dp), verticalAlignment = Alignment.CenterVertically) {
                    Text(host.ip, fontFamily = FontFamily.Monospace, fontWeight = FontWeight.Bold)
                    if (host.isGateway) {
                        Surface(color = SignalOkContainer, shape = MaterialTheme.shapes.extraSmall) {
                            Text(
                                "GW",
                                color = SignalOk,
                                style = MaterialTheme.typography.labelSmall,
                                modifier = Modifier.padding(horizontal = 6.dp, vertical = 2.dp)
                            )
                        }
                    }
                    RiskPill(host.risk.label, host.risk)
                }
                host.rttMs?.let {
                    Text("${it} ms", fontFamily = FontFamily.Monospace, style = MaterialTheme.typography.labelMedium, color = SignalOk)
                }
            }

            val titleLine = listOfNotNull(host.deviceType, host.displayName).joinToString(" · ")
            Text(titleLine, style = MaterialTheme.typography.bodySmall, fontWeight = FontWeight.SemiBold)

            if (!host.mac.isNullOrBlank()) {
                Text(
                    "${host.mac} · ${host.vendor ?: "Desconocido"}",
                    fontFamily = FontFamily.Monospace,
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
            }
            if (host.highlights.isNotEmpty()) {
                Text(
                    host.highlights.joinToString(" · "),
                    style = MaterialTheme.typography.labelSmall,
                    fontFamily = FontFamily.Monospace,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
            }
            if (host.openPorts.isNotEmpty() || host.snmpCommunity != null) {
                val pStr = buildString {
                    if (host.openPorts.isNotEmpty()) append("TCP: ${host.openPorts.joinToString(", ")}")
                    host.snmpCommunity?.let {
                        if (isNotEmpty()) append(" · ")
                        append("SNMP('$it')")
                    }
                }
                Text(
                    pStr,
                    fontFamily = FontFamily.Monospace,
                    style = MaterialTheme.typography.labelSmall,
                    color = MaterialTheme.colorScheme.primary
                )
            }

            FlowRow(horizontalArrangement = Arrangement.spacedBy(4.dp)) {
                TextButton(onClick = onPing) { Text("Ping") }
                TextButton(onClick = onAudit) { Text("Ciber") }
                TextButton(onClick = onTraceSnmp) { Text("L2") }
                TextButton(onClick = onUseAsSwitch) { Text("Switch") }
            }
        }
    }
}
