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
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalClipboardManager
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import com.eduardiker.theotherside.model.MacLookupResult
import com.eduardiker.theotherside.model.MacSource
import com.eduardiker.theotherside.ui.UiState
import com.eduardiker.theotherside.ui.theme.SignalFault
import com.eduardiker.theotherside.ui.theme.SignalOk
import com.eduardiker.theotherside.ui.theme.SignalOkContainer
import com.eduardiker.theotherside.ui.theme.SignalWarn
import com.eduardiker.theotherside.ui.theme.SignalWarnContainer

@Composable
fun MacOuiScreen(
    state: UiState,
    onMacInputChange: (String) -> Unit,
    onAllowOnlineChange: (Boolean) -> Unit,
    onLookup: () -> Unit,
    onTraceInSnmp: (String) -> Unit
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
                        text = "Consulta de fabricante por MAC / OUI",
                        style = MaterialTheme.typography.titleMedium,
                        fontWeight = FontWeight.Bold
                    )
                    Text(
                        text = "Base integrada: ${state.ouiBuiltinCount} prefijos · Caché local: ${state.ouiCachedCount}. Acepta AA:BB:CC:DD:EE:FF, aaaa.bbbb.cccc o salidas pegadas de switch.",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )

                    OutlinedTextField(
                        value = state.macInput,
                        onValueChange = onMacInputChange,
                        label = { Text("MACs o texto con MACs") },
                        placeholder = { Text("Ej: 00:1A:1E:44:21:0A") },
                        minLines = 2,
                        maxLines = 5,
                        modifier = Modifier.fillMaxWidth()
                    )

                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                            Switch(checked = state.macAllowOnline, onCheckedChange = onAllowOnlineChange)
                            Text("Consultar online", style = MaterialTheme.typography.bodySmall)
                        }
                        Button(onClick = onLookup, enabled = !state.isLookingUpMac && state.macInput.isNotBlank()) {
                            Text(if (state.isLookingUpMac) "Buscando..." else "Identificar")
                        }
                    }
                }
            }
        }

        items(state.macResults) { res ->
            MacResultCard(
                result = res,
                onCopy = { clipboard.setText(AnnotatedString(res.mac.ifEmpty { res.query })) },
                onTrace = { if (res.isValid) onTraceInSnmp(res.mac) }
            )
        }

        item { Spacer(Modifier.height(16.dp)) }
    }
}

@Composable
private fun MacResultCard(
    result: MacLookupResult,
    onCopy: () -> Unit,
    onTrace: () -> Unit
) {
    val (badgeBg, badgeFg) = when {
        !result.isValid -> MaterialTheme.colorScheme.errorContainer to SignalFault
        result.source == MacSource.UNKNOWN -> SignalWarnContainer to SignalWarn
        else -> SignalOkContainer to SignalOk
    }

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
                    text = result.mac.ifEmpty { result.query },
                    fontFamily = FontFamily.Monospace,
                    fontWeight = FontWeight.Bold
                )
                Surface(color = badgeBg, shape = MaterialTheme.shapes.extraSmall) {
                    Text(
                        text = result.source.label,
                        color = badgeFg,
                        style = MaterialTheme.typography.labelSmall,
                        modifier = Modifier.padding(horizontal = 7.dp, vertical = 2.dp)
                    )
                }
            }

            Text(
                text = result.vendor,
                style = MaterialTheme.typography.titleSmall,
                fontWeight = FontWeight.SemiBold
            )

            result.deviceHint?.let {
                Text(
                    text = "Tipo probable: $it",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.primary
                )
            }

            result.notes.forEach { note ->
                Text(
                    text = "• $note",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
            }

            if (result.isValid) {
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    TextButton(onClick = onCopy) { Text("Copiar MAC") }
                    TextButton(onClick = onTrace) { Text("Trazar en SNMP L2") }
                }
            }
        }
    }
}
