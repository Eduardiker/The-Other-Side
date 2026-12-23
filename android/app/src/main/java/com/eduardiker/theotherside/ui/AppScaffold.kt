package com.eduardiker.theotherside.ui

import android.content.Intent
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.padding
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Build
import androidx.compose.material.icons.filled.Cable
import androidx.compose.material.icons.filled.DarkMode
import androidx.compose.material.icons.filled.LightMode
import androidx.compose.material.icons.filled.Search
import androidx.compose.material.icons.filled.Security
import androidx.compose.material.icons.filled.Share
import androidx.compose.material.icons.filled.Speed
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.material3.TopAppBar
import androidx.compose.runtime.Composable
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import com.eduardiker.theotherside.ui.screens.CiberScreen
import com.eduardiker.theotherside.ui.screens.LatencyScreen
import com.eduardiker.theotherside.ui.screens.LinkLanScreen
import com.eduardiker.theotherside.ui.screens.MacOuiScreen
import com.eduardiker.theotherside.ui.screens.ToolsScreen
import com.eduardiker.theotherside.ui.theme.TheOtherSideTheme

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun AppScaffold(viewModel: MainViewModel) {
    val state by viewModel.state.collectAsState()
    val context = LocalContext.current
    val dark = state.darkTheme ?: isSystemInDarkTheme()
    var showShareMenu by remember { mutableStateOf(false) }

    TheOtherSideTheme(darkTheme = dark) {
        Scaffold(
            topBar = {
                TopAppBar(
                    title = {
                        Text(
                            text = "The Other Side",
                            fontWeight = FontWeight.Bold
                        )
                    },
                    actions = {
                        Box {
                            IconButton(onClick = { showShareMenu = true }) {
                                Icon(Icons.Default.Share, contentDescription = "Compartir informe")
                            }
                            DropdownMenu(
                                expanded = showShareMenu,
                                onDismissRequest = { showShareMenu = false }
                            ) {
                                DropdownMenuItem(
                                    text = { Text("Compartir Informe (.md + Mermaid)") },
                                    onClick = {
                                        showShareMenu = false
                                        val report = viewModel.buildShareableReport()
                                        val sendIntent = Intent(Intent.ACTION_SEND).apply {
                                            type = "text/plain"
                                            putExtra(Intent.EXTRA_SUBJECT, "Informe de red — The Other Side")
                                            putExtra(Intent.EXTRA_TEXT, report)
                                        }
                                        context.startActivity(Intent.createChooser(sendIntent, "Compartir informe técnico"))
                                    }
                                )
                                DropdownMenuItem(
                                    text = { Text("Compartir Inventario CSV (Excel)") },
                                    onClick = {
                                        showShareMenu = false
                                        val csv = viewModel.buildShareableCsv()
                                        val sendIntent = Intent(Intent.ACTION_SEND).apply {
                                            type = "text/csv"
                                            putExtra(Intent.EXTRA_SUBJECT, "Inventario LAN — The Other Side")
                                            putExtra(Intent.EXTRA_TEXT, csv)
                                        }
                                        context.startActivity(Intent.createChooser(sendIntent, "Compartir CSV"))
                                    }
                                )
                            }
                        }
                        IconButton(onClick = { viewModel.toggleTheme(dark) }) {
                            Icon(
                                imageVector = if (dark) Icons.Default.LightMode else Icons.Default.DarkMode,
                                contentDescription = "Cambiar tema"
                            )
                        }
                    }
                )
            },
            bottomBar = {
                NavigationBar {
                    NavigationBarItem(
                        selected = state.activeTab == AppTab.LINK_LAN,
                        onClick = { viewModel.selectTab(AppTab.LINK_LAN) },
                        icon = { Icon(Icons.Default.Cable, contentDescription = null) },
                        label = { Text("LAN 360°", maxLines = 1, overflow = TextOverflow.Ellipsis) }
                    )
                    NavigationBarItem(
                        selected = state.activeTab == AppTab.CIBER,
                        onClick = { viewModel.selectTab(AppTab.CIBER) },
                        icon = { Icon(Icons.Default.Security, contentDescription = null) },
                        label = { Text("Ciber", maxLines = 1, overflow = TextOverflow.Ellipsis) }
                    )
                    NavigationBarItem(
                        selected = state.activeTab == AppTab.MAC_OUI,
                        onClick = { viewModel.selectTab(AppTab.MAC_OUI) },
                        icon = { Icon(Icons.Default.Search, contentDescription = null) },
                        label = { Text("MAC", maxLines = 1, overflow = TextOverflow.Ellipsis) }
                    )
                    NavigationBarItem(
                        selected = state.activeTab == AppTab.LATENCY,
                        onClick = { viewModel.selectTab(AppTab.LATENCY) },
                        icon = { Icon(Icons.Default.Speed, contentDescription = null) },
                        label = { Text("Ping/MTU", maxLines = 1, overflow = TextOverflow.Ellipsis) }
                    )
                    NavigationBarItem(
                        selected = state.activeTab == AppTab.TOOLS,
                        onClick = { viewModel.selectTab(AppTab.TOOLS) },
                        icon = { Icon(Icons.Default.Build, contentDescription = null) },
                        label = { Text("Herram.", maxLines = 1, overflow = TextOverflow.Ellipsis) }
                    )
                }
            }
        ) { innerPadding ->
            Box(modifier = Modifier.padding(innerPadding)) {
                when (state.activeTab) {
                    AppTab.LINK_LAN -> LinkLanScreen(
                        state = state,
                        onRefreshLink = viewModel::refreshLinkInfo,
                        onLanScopeChange = viewModel::updateLanScope,
                        onLanSnmpCommunityChange = viewModel::updateLanSnmpCommunity,
                        onStartLanScan = viewModel::startLanScan,
                        onFilterChange = viewModel::updateLanFilter,
                        onPingHost = viewModel::sendToPing,
                        onAuditHost = viewModel::sendToCiberHost,
                        onTraceSnmpTarget = viewModel::sendToSnmpTarget,
                        onUseAsSwitchSeed = viewModel::sendToSnmpSeed
                    )
                    AppTab.CIBER -> CiberScreen(
                        state = state,
                        onModeChange = viewModel::updateCiberMode,
                        onTargetChange = viewModel::updateCiberTarget,
                        onCheckSnmpChange = viewModel::updateCiberCheckSnmp,
                        onRunAudit = viewModel::runCiberAudit,
                        onAuditSingleHost = viewModel::sendToCiberHost,
                        onPingHost = viewModel::sendToPing
                    )
                    AppTab.MAC_OUI -> MacOuiScreen(
                        state = state,
                        onMacInputChange = viewModel::updateMacInput,
                        onAllowOnlineChange = viewModel::updateMacOnline,
                        onLookup = viewModel::runMacLookup,
                        onTraceInSnmp = viewModel::sendToSnmpTarget
                    )
                    AppTab.LATENCY -> LatencyScreen(
                        state = state,
                        onPingTargetChange = viewModel::updatePingTarget,
                        onTogglePing = viewModel::togglePing,
                        onQuickPing = viewModel::startPing,
                        onMtrTargetChange = viewModel::updateMtrTarget,
                        onRunMtr = viewModel::runTraceroute,
                        onMtuTargetChange = viewModel::updateMtuTarget,
                        onRunPathMtu = viewModel::runPathMtu
                    )
                    AppTab.TOOLS -> ToolsScreen(
                        state = state,
                        onSelectSubTab = viewModel::selectToolsSubTab,
                        onSeedIpChange = viewModel::updateSnmpSeedIp,
                        onSnmpTargetChange = viewModel::updateSnmpTarget,
                        onCommunityChange = viewModel::updateSnmpCommunity,
                        onPortChange = viewModel::updateSnmpPort,
                        onMaxHopsChange = viewModel::updateSnmpMaxHops,
                        onRunSnmpTrace = viewModel::runSnmpTrace,
                        onCidrInputChange = viewModel::updateCidrInput,
                        onCidrSplitChange = viewModel::updateCidrSplit,
                        onCalculateCidr = viewModel::runCidrCalc,
                        onHttpUrlChange = viewModel::updateHttpUrl,
                        onInspectHttpTls = viewModel::runHttpTlsInspect,
                        onWolMacChange = viewModel::updateWolMac,
                        onWolBroadcastChange = viewModel::updateWolBroadcast,
                        onSendWol = viewModel::runSendWol
                    )
                }
            }
        }
    }
}
