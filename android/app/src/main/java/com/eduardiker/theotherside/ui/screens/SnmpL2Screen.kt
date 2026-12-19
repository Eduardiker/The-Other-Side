package com.eduardiker.theotherside.ui.screens

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import com.eduardiker.theotherside.model.NextHopType
import com.eduardiker.theotherside.model.SnmpSwitchHop
import com.eduardiker.theotherside.ui.UiState
import com.eduardiker.theotherside.ui.theme.SignalFault
import com.eduardiker.theotherside.ui.theme.SignalFaultContainer
import com.eduardiker.theotherside.ui.theme.SignalOk
import com.eduardiker.theotherside.ui.theme.SignalOkContainer
import com.eduardiker.theotherside.ui.theme.SignalWarn

@Composable
fun SnmpL2Screen(
    state: UiState,
    onSeedIpChange: (String) -> Unit,
    onTargetChange: (String) -> Unit,
    onCommunityChange: (String) -> Unit,
    onPortChange: (String) -> Unit,
    onMaxHopsChange: (String) -> Unit,
    onRunTrace: () -> Unit
) {
    val result = state.snmpResult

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
                        text = "Traza de saltos L2 entre switches (SNMPv2c)",
                        style = MaterialTheme.typography.titleMedium,
                        fontWeight = FontWeight.Bold
                    )
                    Text(
                        text = "Funciona sin root desde el móvil. Sigue tablas MAC (Q-BRIDGE/BRIDGE-MIB) y vecinos LLDP/CDP hasta el puerto final.",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )

                    OutlinedTextField(
                        value = state.snmpSeedIp,
                        onValueChange = onSeedIpChange,
                        label = { Text("IP del switch inicial") },
                        placeholder = { Text("Ej: 10.10.0.1") },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth()
                    )

                    OutlinedTextField(
                        value = state.snmpTarget,
                        onValueChange = onTargetChange,
                        label = { Text("MAC o IP del equipo a localizar") },
                        placeholder = { Text("Ej: 00:40:8C:10:20:30 o 10.10.20.45") },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth()
                    )

                    Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        OutlinedTextField(
                            value = state.snmpCommunity,
                            onValueChange = onCommunityChange,
                            label = { Text("Comunidad") },
                            singleLine = true,
                            modifier = Modifier.weight(1.4f)
                        )
                        OutlinedTextField(
                            value = state.snmpPort,
                            onValueChange = onPortChange,
                            label = { Text("Puerto") },
                            singleLine = true,
                            modifier = Modifier.weight(0.8f)
                        )
                        OutlinedTextField(
                            value = state.snmpMaxHops,
                            onValueChange = onMaxHopsChange,
                            label = { Text("Saltos") },
                            singleLine = true,
                            modifier = Modifier.weight(0.8f)
                        )
                    }

                    Button(
                        onClick = onRunTrace,
                        enabled = !state.isTracingSnmp,
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Text(if (state.isTracingSnmp) "Consultando switches por SNMP..." else "Trazar saltos L2")
                    }

                    if (state.isTracingSnmp) {
                        LinearProgressIndicator(modifier = Modifier.fillMaxWidth())
                    }

                    state.snmpError?.let {
                        Text(it, color = SignalFault, style = MaterialTheme.typography.bodySmall)
                    }
                }
            }
        }

        // Banner resumen si se localizó el puerto final
        if (result != null) {
            item {
                if (result.reachedEndpointPort) {
                    Surface(
                        color = SignalOkContainer,
                        shape = MaterialTheme.shapes.medium,
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Column(Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                            Text(
                                text = "Equipo localizado tras ${result.totalSwitchHops} salto(s) L2",
                                color = SignalOk,
                                fontWeight = FontWeight.Bold
                            )
                            Text(
                                text = "MAC ${result.targetMac} (${result.targetVendor ?: "Desconocido"})",
                                fontFamily = FontFamily.Monospace,
                                style = MaterialTheme.typography.bodySmall
                            )
                            Text(
                                text = "Switch: ${result.endpointSwitch}  →  Puerto: ${result.endpointPort}",
                                fontFamily = FontFamily.Monospace,
                                fontWeight = FontWeight.Bold,
                                color = SignalOk
                            )
                        }
                    }
                }
                result.warnings.forEach { w ->
                    Text(w, color = SignalWarn, style = MaterialTheme.typography.bodySmall, modifier = Modifier.padding(top = 6.dp))
                }
            }

            items(result.hops, key = { it.hopIndex }) { hop ->
                SnmpHopCard(hop)
            }
        }

        item { Spacer(Modifier.height(16.dp)) }
    }
}

@Composable
private fun SnmpHopCard(hop: SnmpSwitchHop) {
    val hasErrors = (hop.egressInErrors ?: 0) > 0 || (hop.egressOutErrors ?: 0) > 0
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
                    text = "Switch #${hop.hopIndex} · ${hop.sysName ?: hop.switchIp}",
                    fontWeight = FontWeight.Bold
                )
                Text(
                    text = hop.discoveryProtocol,
                    fontFamily = FontFamily.Monospace,
                    style = MaterialTheme.typography.labelSmall,
                    color = MaterialTheme.colorScheme.primary
                )
            }

            Text(
                text = "IP: ${hop.switchIp}  |  Puerto salida: ${hop.egressPort ?: "—"}  |  VLAN: ${hop.vlanId ?: "—"}",
                fontFamily = FontFamily.Monospace,
                style = MaterialTheme.typography.bodySmall
            )

            Row(horizontalArrangement = Arrangement.spacedBy(12.dp), verticalAlignment = Alignment.CenterVertically) {
                hop.egressSpeedMbps?.let { spd ->
                    Text(
                        text = if (spd >= 1000) "${spd / 1000} Gbps" else "$spd Mbps",
                        fontFamily = FontFamily.Monospace,
                        style = MaterialTheme.typography.labelMedium,
                        color = SignalOk
                    )
                }
                if (hasErrors) {
                    Surface(color = SignalFaultContainer, shape = MaterialTheme.shapes.extraSmall) {
                        Text(
                            text = "Errores RX/TX: ${hop.egressInErrors ?: 0}/${hop.egressOutErrors ?: 0}",
                            color = SignalFault,
                            fontFamily = FontFamily.Monospace,
                            style = MaterialTheme.typography.labelSmall,
                            modifier = Modifier.padding(horizontal = 6.dp, vertical = 2.dp)
                        )
                    }
                }
            }

            val nextLabel = when (hop.nextHopType) {
                NextHopType.SWITCH -> "↓ Siguiente switch: ${hop.nextDeviceName ?: hop.nextDeviceIp} (${hop.nextDevicePort ?: "trunk"})"
                NextHopType.ENDPOINT -> "✓ Puerto final de acceso (${hop.nextDeviceName ?: "Endpoint"})"
                NextHopType.ERROR -> "✕ Error SNMP"
                NextHopType.LOOP -> "↺ Bucle detectado"
                NextHopType.UNKNOWN -> "? MAC no encontrada en tabla FDB"
            }
            Text(
                text = nextLabel,
                style = MaterialTheme.typography.bodySmall,
                fontWeight = FontWeight.SemiBold,
                color = when (hop.nextHopType) {
                    NextHopType.ENDPOINT -> SignalOk
                    NextHopType.ERROR -> SignalFault
                    else -> MaterialTheme.colorScheme.primary
                }
            )
        }
    }
}
