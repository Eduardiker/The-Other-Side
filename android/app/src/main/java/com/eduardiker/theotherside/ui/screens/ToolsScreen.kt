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
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.FilterChip
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import com.eduardiker.theotherside.ui.ToolsSubTab
import com.eduardiker.theotherside.ui.UiState
import com.eduardiker.theotherside.ui.theme.SignalFault
import com.eduardiker.theotherside.ui.theme.SignalOk
import com.eduardiker.theotherside.ui.theme.SignalWarn

@OptIn(ExperimentalLayoutApi::class)
@Composable
fun ToolsScreen(
    state: UiState,
    onSelectSubTab: (ToolsSubTab) -> Unit,
    // SNMP L2 callbacks
    onSeedIpChange: (String) -> Unit,
    onSnmpTargetChange: (String) -> Unit,
    onCommunityChange: (String) -> Unit,
    onPortChange: (String) -> Unit,
    onMaxHopsChange: (String) -> Unit,
    onRunSnmpTrace: () -> Unit,
    // CIDR callbacks
    onCidrInputChange: (String) -> Unit,
    onCidrSplitChange: (String) -> Unit,
    onCalculateCidr: () -> Unit,
    // HTTP/SSL callbacks
    onHttpUrlChange: (String) -> Unit,
    onInspectHttpTls: () -> Unit,
    // WoL callbacks
    onWolMacChange: (String) -> Unit,
    onWolBroadcastChange: (String) -> Unit,
    onSendWol: () -> Unit
) {
    Column(modifier = Modifier.fillMaxSize()) {
        FlowRow(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 14.dp, vertical = 6.dp),
            horizontalArrangement = Arrangement.spacedBy(8.dp)
        ) {
            ToolsSubTab.entries.forEach { tab ->
                FilterChip(
                    selected = state.activeToolsSubTab == tab,
                    onClick = { onSelectSubTab(tab) },
                    label = { Text(tab.label) }
                )
            }
        }

        when (state.activeToolsSubTab) {
            ToolsSubTab.SNMP_L2 -> SnmpL2Screen(
                state = state,
                onSeedIpChange = onSeedIpChange,
                onTargetChange = onSnmpTargetChange,
                onCommunityChange = onCommunityChange,
                onPortChange = onPortChange,
                onMaxHopsChange = onMaxHopsChange,
                onRunTrace = onRunSnmpTrace
            )
            ToolsSubTab.CIDR -> CidrToolContent(
                state = state,
                onInputChange = onCidrInputChange,
                onSplitChange = onCidrSplitChange,
                onCalculate = onCalculateCidr
            )
            ToolsSubTab.HTTP_SSL -> HttpTlsToolContent(
                state = state,
                onUrlChange = onHttpUrlChange,
                onInspect = onInspectHttpTls
            )
            ToolsSubTab.WOL -> WolToolContent(
                state = state,
                onMacChange = onWolMacChange,
                onBroadcastChange = onWolBroadcastChange,
                onSend = onSendWol
            )
        }
    }
}

@Composable
private fun CidrToolContent(
    state: UiState,
    onInputChange: (String) -> Unit,
    onSplitChange: (String) -> Unit,
    onCalculate: () -> Unit
) {
    LazyColumn(
        modifier = Modifier
            .fillMaxSize()
            .padding(horizontal = 14.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        item {
            Card(colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface), modifier = Modifier.fillMaxWidth()) {
                Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                    Text("Calculadora CIDR / Wildcard / Subredes", style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.Bold)
                    OutlinedTextField(
                        value = state.cidrInput,
                        onValueChange = onInputChange,
                        label = { Text("CIDR (ej. 192.168.10.45/26) o IP MÁSCARA") },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth()
                    )
                    OutlinedTextField(
                        value = state.cidrSplitPrefix,
                        onValueChange = onSplitChange,
                        label = { Text("Dividir en subredes /prefijo (opcional, ej. 28)") },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth()
                    )
                    Button(onClick = onCalculate, modifier = Modifier.fillMaxWidth()) {
                        Text("Calcular subred (100% offline)")
                    }
                    state.cidrError?.let {
                        Text(it, color = SignalFault, style = MaterialTheme.typography.bodySmall)
                    }
                }
            }
        }

        state.cidrResult?.let { r ->
            item {
                Card(colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface), modifier = Modifier.fillMaxWidth()) {
                    Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                        Text(r.cidr, style = MaterialTheme.typography.titleMedium, fontFamily = FontFamily.Monospace, fontWeight = FontWeight.Bold)
                        Text(r.scope, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                        HorizontalDivider(color = MaterialTheme.colorScheme.outline)
                        KeyValRow("Red / Broadcast", "${r.network}  /  ${r.broadcast}")
                        KeyValRow("Máscara", r.netmask)
                        KeyValRow("Wildcard (ACL/OSPF)", r.wildcard)
                        KeyValRow("Rango útil", "${r.firstUsable} — ${r.lastUsable}")
                        KeyValRow("Hosts utilizables", r.usableHosts.toString())
                    }
                }
            }
            if (r.subnets.isNotEmpty()) {
                items(r.subnets) { sub ->
                    Card(colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface), modifier = Modifier.fillMaxWidth()) {
                        Column(Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(2.dp)) {
                            Text(sub.cidr, fontFamily = FontFamily.Monospace, fontWeight = FontWeight.Bold)
                            Text("Útil: ${sub.range}  ·  Bcast: ${sub.broadcast}", fontFamily = FontFamily.Monospace, style = MaterialTheme.typography.bodySmall)
                        }
                    }
                }
            }
        }
        item { Spacer(Modifier.height(16.dp)) }
    }
}

@Composable
private fun HttpTlsToolContent(
    state: UiState,
    onUrlChange: (String) -> Unit,
    onInspect: () -> Unit
) {
    LazyColumn(
        modifier = Modifier
            .fillMaxSize()
            .padding(horizontal = 14.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        item {
            Card(colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface), modifier = Modifier.fillMaxWidth()) {
                Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                    Text("Inspector HTTP / Certificado SSL-TLS", style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.Bold)
                    Text(
                        "Mide tiempos TCP/TLS/TTFB, código HTTP y caducidad del certificado SSL (soporta autofirmados de firewalls/switches).",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                    OutlinedTextField(
                        value = state.httpUrlInput,
                        onValueChange = onUrlChange,
                        label = { Text("URL o host (ej. https://google.com o 192.168.1.1:8443)") },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth()
                    )
                    Button(onClick = onInspect, enabled = !state.isInspectingHttp, modifier = Modifier.fillMaxWidth()) {
                        Text(if (state.isInspectingHttp) "Inspeccionando..." else "Inspeccionar HTTP / SSL")
                    }
                    if (state.isInspectingHttp) LinearProgressIndicator(modifier = Modifier.fillMaxWidth())
                }
            }
        }

        state.httpTlsResult?.let { r ->
            item {
                Card(colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface), modifier = Modifier.fillMaxWidth()) {
                    Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                        Text(r.url, fontFamily = FontFamily.Monospace, fontWeight = FontWeight.Bold)
                        r.error?.let { Text(it, color = SignalFault, style = MaterialTheme.typography.bodySmall) }
                        KeyValRow("IP / Estado HTTP", "${r.resolvedIp ?: "—"}  ·  HTTP ${r.statusCode ?: "—"}")
                        r.server?.let { KeyValRow("Servidor", it) }
                        r.title?.let { KeyValRow("Título", it) }
                        KeyValRow(
                            "Tiempos",
                            "TCP ${r.tcpMs ?: "—"} ms · TLS ${r.tlsMs ?: "—"} ms · TTFB ${r.ttfbMs ?: "—"} ms"
                        )
                        if (r.certCn != null || r.certNotAfter != null) {
                            HorizontalDivider(color = MaterialTheme.colorScheme.outline)
                            KeyValRow("Certificado CN", r.certCn ?: "—")
                            KeyValRow("Emisor", r.certIssuer ?: "—")
                            val days = r.certDaysLeft
                            val expCol = when {
                                days == null -> MaterialTheme.colorScheme.onSurface
                                days < 0 -> SignalFault
                                days <= 30 -> SignalWarn
                                else -> SignalOk
                            }
                            Text(
                                text = "Expira: ${r.certNotAfter ?: "—"} (${days?.let { "$it días" } ?: "—"})",
                                fontFamily = FontFamily.Monospace,
                                fontWeight = FontWeight.Bold,
                                color = expCol
                            )
                        }
                    }
                }
            }
        }
        item { Spacer(Modifier.height(16.dp)) }
    }
}

@Composable
private fun WolToolContent(
    state: UiState,
    onMacChange: (String) -> Unit,
    onBroadcastChange: (String) -> Unit,
    onSend: () -> Unit
) {
    LazyColumn(
        modifier = Modifier
            .fillMaxSize()
            .padding(horizontal = 14.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        item {
            Card(colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface), modifier = Modifier.fillMaxWidth()) {
                Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                    Text("Wake-on-LAN (Magic Packet)", style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.Bold)
                    OutlinedTextField(
                        value = state.wolMacInput,
                        onValueChange = onMacChange,
                        label = { Text("Dirección MAC del equipo (ej. AA:BB:CC:DD:EE:FF)") },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth()
                    )
                    OutlinedTextField(
                        value = state.wolBroadcastInput,
                        onValueChange = onBroadcastChange,
                        label = { Text("IP Broadcast (ej. 255.255.255.255 o 192.168.1.255)") },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth()
                    )
                    Button(onClick = onSend, enabled = state.wolMacInput.isNotBlank(), modifier = Modifier.fillMaxWidth()) {
                        Text("Enviar Magic Packet (UDP/9)")
                    }
                    state.wolResult?.let { r ->
                        Text(
                            text = r.message,
                            color = if (r.success) SignalOk else SignalFault,
                            fontWeight = FontWeight.Medium,
                            style = MaterialTheme.typography.bodySmall
                        )
                    }
                }
            }
        }
    }
}

@Composable
private fun KeyValRow(label: String, value: String) {
    Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
        Text(label, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
        Text(value, style = MaterialTheme.typography.bodySmall, fontFamily = FontFamily.Monospace, fontWeight = FontWeight.Medium)
    }
}
