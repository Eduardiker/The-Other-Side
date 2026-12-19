package com.eduardiker.theotherside.ui

import android.content.Intent
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.padding
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Cable
import androidx.compose.material.icons.filled.DarkMode
import androidx.compose.material.icons.filled.DeviceHub
import androidx.compose.material.icons.filled.LightMode
import androidx.compose.material.icons.filled.Search
import androidx.compose.material.icons.filled.Share
import androidx.compose.material.icons.filled.Speed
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
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import com.eduardiker.theotherside.ui.screens.LatencyScreen
import com.eduardiker.theotherside.ui.screens.LinkLanScreen
import com.eduardiker.theotherside.ui.screens.MacOuiScreen
import com.eduardiker.theotherside.ui.screens.SnmpL2Screen
import com.eduardiker.theotherside.ui.theme.TheOtherSideTheme

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun AppScaffold(viewModel: MainViewModel) {
    val state by viewModel.state.collectAsState()
    val context = LocalContext.current
    val dark = state.darkTheme ?: isSystemInDarkTheme()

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
                        IconButton(onClick = {
                            val report = viewModel.buildShareableReport()
                            val sendIntent = Intent(Intent.ACTION_SEND).apply {
                                type = "text/plain"
                                putExtra(Intent.EXTRA_SUBJECT, "Informe de red — The Other Side")
                                putExtra(Intent.EXTRA_TEXT, report)
                            }
                            context.startActivity(Intent.createChooser(sendIntent, "Compartir informe técnico"))
                        }) {
                            Icon(Icons.Default.Share, contentDescription = "Compartir informe")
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
                        label = { Text("Enlace/LAN") }
                    )
                    NavigationBarItem(
                        selected = state.activeTab == AppTab.MAC_OUI,
                        onClick = { viewModel.selectTab(AppTab.MAC_OUI) },
                        icon = { Icon(Icons.Default.Search, contentDescription = null) },
                        label = { Text("MAC/OUI") }
                    )
                    NavigationBarItem(
                        selected = state.activeTab == AppTab.LATENCY,
                        onClick = { viewModel.selectTab(AppTab.LATENCY) },
                        icon = { Icon(Icons.Default.Speed, contentDescription = null) },
                        label = { Text("Ping/MTR") }
                    )
                    NavigationBarItem(
                        selected = state.activeTab == AppTab.SNMP_L2,
                        onClick = { viewModel.selectTab(AppTab.SNMP_L2) },
                        icon = { Icon(Icons.Default.DeviceHub, contentDescription = null) },
                        label = { Text("SNMP L2") }
                    )
                }
            }
        ) { innerPadding ->
            Box(modifier = Modifier.padding(innerPadding)) {
                when (state.activeTab) {
                    AppTab.LINK_LAN -> LinkLanScreen(
                        state = state,
                        onRefreshLink = viewModel::refreshLinkInfo,
                        onStartLanScan = viewModel::startLanScan,
                        onFilterChange = viewModel::updateLanFilter,
                        onPingHost = viewModel::sendToPing,
                        onTraceSnmpTarget = viewModel::sendToSnmpTarget,
                        onUseAsSwitchSeed = viewModel::sendToSnmpSeed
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
                        onRunMtr = viewModel::runTraceroute
                    )
                    AppTab.SNMP_L2 -> SnmpL2Screen(
                        state = state,
                        onSeedIpChange = viewModel::updateSnmpSeedIp,
                        onTargetChange = viewModel::updateSnmpTarget,
                        onCommunityChange = viewModel::updateSnmpCommunity,
                        onPortChange = viewModel::updateSnmpPort,
                        onMaxHopsChange = viewModel::updateSnmpMaxHops,
                        onRunTrace = viewModel::runSnmpTrace
                    )
                }
            }
        }
    }
}
