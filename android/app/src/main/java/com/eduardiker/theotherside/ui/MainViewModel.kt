package com.eduardiker.theotherside.ui

import android.app.Application
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import com.eduardiker.theotherside.model.ActiveLinkInfo
import com.eduardiker.theotherside.model.LanHost
import com.eduardiker.theotherside.model.MacLookupResult
import com.eduardiker.theotherside.model.PingSample
import com.eduardiker.theotherside.model.SnmpTraceResult
import com.eduardiker.theotherside.model.TracerouteHop
import com.eduardiker.theotherside.model.TracerouteResult
import com.eduardiker.theotherside.network.LanScanner
import com.eduardiker.theotherside.network.LatencyEngine
import com.eduardiker.theotherside.network.LinkInspector
import com.eduardiker.theotherside.network.MacOuiLookup
import com.eduardiker.theotherside.network.SnmpL2Tracer
import kotlinx.coroutines.Job
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch

enum class AppTab(val title: String) {
    LINK_LAN("Enlace y LAN"),
    MAC_OUI("MAC / OUI"),
    LATENCY("Ping y MTR"),
    SNMP_L2("SNMP L2")
}

data class UiState(
    val activeTab: AppTab = AppTab.LINK_LAN,
    val darkTheme: Boolean? = null,
    val linkInfo: ActiveLinkInfo? = null,

    // LAN Scanner
    val isScanningLan: Boolean = false,
    val lanScanProgress: Float = 0f,
    val lanHosts: List<LanHost> = emptyList(),
    val lanFilter: String = "",

    // MAC / OUI
    val macInput: String = "",
    val macAllowOnline: Boolean = true,
    val isLookingUpMac: Boolean = false,
    val macResults: List<MacLookupResult> = emptyList(),
    val ouiBuiltinCount: Int = 0,
    val ouiCachedCount: Int = 0,

    // Ping & MTR
    val pingTarget: String = "1.1.1.1",
    val isPinging: Boolean = false,
    val pingSamples: List<PingSample> = emptyList(),
    val pingError: String? = null,
    val mtrTarget: String = "1.1.1.1",
    val mtrMaxHops: Int = 15,
    val isTracingMtr: Boolean = false,
    val mtrLiveHops: List<TracerouteHop> = emptyList(),
    val mtrResult: TracerouteResult? = null,

    // SNMP L2
    val snmpSeedIp: String = "",
    val snmpTarget: String = "",
    val snmpCommunity: String = "public",
    val snmpPort: String = "161",
    val snmpMaxHops: String = "10",
    val isTracingSnmp: Boolean = false,
    val snmpResult: SnmpTraceResult? = null,
    val snmpError: String? = null
)

class MainViewModel(application: Application) : AndroidViewModel(application) {
    private val macLookup = MacOuiLookup.fromContext(application)

    private val _state = MutableStateFlow(
        UiState(
            ouiBuiltinCount = macLookup.builtinCount(),
            ouiCachedCount = macLookup.cachedCount()
        )
    )
    val state: StateFlow<UiState> = _state.asStateFlow()

    private var pingJob: Job? = null
    private var mtrJob: Job? = null
    private var lanJob: Job? = null

    init {
        refreshLinkInfo()
    }

    fun selectTab(tab: AppTab) {
        _state.update { it.copy(activeTab = tab) }
    }

    fun toggleTheme(currentlyDark: Boolean) {
        _state.update { it.copy(darkTheme = !currentlyDark) }
    }

    fun refreshLinkInfo() {
        val info = LinkInspector.inspect(getApplication())
        _state.update { cur ->
            val defaultGw = info.gateway
            cur.copy(
                linkInfo = info,
                snmpSeedIp = cur.snmpSeedIp.ifBlank { defaultGw.orEmpty() },
                ouiCachedCount = macLookup.cachedCount()
            )
        }
    }

    // ---- LAN Scanner ----
    fun updateLanFilter(text: String) {
        _state.update { it.copy(lanFilter = text) }
    }

    fun startLanScan() {
        val info = _state.value.linkInfo ?: LinkInspector.inspect(getApplication())
        val localIp = info.ipv4 ?: return
        lanJob?.cancel()
        lanJob = viewModelScope.launch {
            _state.update { it.copy(isScanningLan = true, lanScanProgress = 0.02f) }
            val hosts = LanScanner.scanLocal24(
                localIpv4 = localIp,
                gatewayIp = info.gateway,
                macLookup = macLookup
            ) { done, total ->
                _state.update { it.copy(lanScanProgress = done.toFloat() / total.toFloat()) }
            }
            _state.update { it.copy(isScanningLan = false, lanScanProgress = 1f, lanHosts = hosts) }
        }
    }

    // ---- MAC / OUI ----
    fun updateMacInput(value: String) {
        _state.update { it.copy(macInput = value) }
    }

    fun updateMacOnline(allow: Boolean) {
        _state.update { it.copy(macAllowOnline = allow) }
    }

    fun runMacLookup() {
        val candidates = MacOuiLookup.extractMacCandidates(_state.value.macInput)
        if (candidates.isEmpty()) return
        val allowOnline = _state.value.macAllowOnline
        viewModelScope.launch {
            _state.update { it.copy(isLookingUpMac = true) }
            val results = candidates.take(60).map { macLookup.lookup(it, allowOnline = allowOnline) }
            _state.update {
                it.copy(
                    isLookingUpMac = false,
                    macResults = results,
                    ouiCachedCount = macLookup.cachedCount()
                )
            }
        }
    }

    // ---- Ping & MTR ----
    fun updatePingTarget(value: String) {
        _state.update { it.copy(pingTarget = value) }
    }

    fun updateMtrTarget(value: String) {
        _state.update { it.copy(mtrTarget = value) }
    }

    fun togglePing() {
        if (_state.value.isPinging) {
            stopPing()
        } else {
            startPing(_state.value.pingTarget)
        }
    }

    fun startPing(target: String) {
        val trimmed = target.trim()
        if (trimmed.isEmpty()) return
        pingJob?.cancel()
        _state.update {
            it.copy(
                pingTarget = trimmed,
                isPinging = true,
                pingSamples = emptyList(),
                pingError = null
            )
        }
        pingJob = viewModelScope.launch {
            try {
                LatencyEngine.streamPing(trimmed, intervalMs = 1000L).collect { sample ->
                    _state.update { cur ->
                        val updated = (cur.pingSamples + sample).takeLast(60)
                        cur.copy(pingSamples = updated)
                    }
                }
            } catch (e: Exception) {
                _state.update { it.copy(isPinging = false, pingError = e.message) }
            }
        }
    }

    fun stopPing() {
        pingJob?.cancel()
        pingJob = null
        _state.update { it.copy(isPinging = false) }
    }

    fun runTraceroute() {
        val target = _state.value.mtrTarget.trim()
        if (target.isEmpty()) return
        mtrJob?.cancel()
        mtrJob = viewModelScope.launch {
            _state.update { it.copy(isTracingMtr = true, mtrLiveHops = emptyList(), mtrResult = null) }
            try {
                val res = LatencyEngine.runTraceroute(
                    target = target,
                    maxHops = _state.value.mtrMaxHops,
                    probesPerHop = 2
                ) { hop ->
                    _state.update { cur -> cur.copy(mtrLiveHops = cur.mtrLiveHops + hop) }
                }
                _state.update { it.copy(isTracingMtr = false, mtrResult = res, mtrLiveHops = res.hops) }
            } catch (e: Exception) {
                _state.update {
                    it.copy(
                        isTracingMtr = false,
                        mtrResult = TracerouteResult(
                            target = target,
                            resolvedIp = null,
                            reached = false,
                            hops = emptyList(),
                            warnings = listOf(e.message ?: "Error en traceroute")
                        )
                    )
                }
            }
        }
    }

    // ---- SNMP L2 ----
    fun updateSnmpSeedIp(v: String) = _state.update { it.copy(snmpSeedIp = v) }
    fun updateSnmpTarget(v: String) = _state.update { it.copy(snmpTarget = v) }
    fun updateSnmpCommunity(v: String) = _state.update { it.copy(snmpCommunity = v) }
    fun updateSnmpPort(v: String) = _state.update { it.copy(snmpPort = v) }
    fun updateSnmpMaxHops(v: String) = _state.update { it.copy(snmpMaxHops = v) }

    fun runSnmpTrace() {
        val st = _state.value
        val seed = st.snmpSeedIp.trim()
        val target = st.snmpTarget.trim()
        if (seed.isEmpty() || target.isEmpty()) {
            _state.update { it.copy(snmpError = "Indica la IP del switch inicial y la MAC o IP a localizar.") }
            return
        }
        val port = st.snmpPort.toIntOrNull()?.coerceIn(1, 65535) ?: 161
        val maxHops = st.snmpMaxHops.toIntOrNull()?.coerceIn(1, 25) ?: 10
        val comm = st.snmpCommunity.trim().ifEmpty { "public" }

        viewModelScope.launch {
            _state.update { it.copy(isTracingSnmp = true, snmpError = null, snmpResult = null) }
            val res = SnmpL2Tracer.traceL2Switches(
                seedSwitchIp = seed,
                target = target,
                community = comm,
                port = port,
                maxHops = maxHops,
                macLookup = macLookup
            )
            _state.update {
                it.copy(
                    isTracingSnmp = false,
                    snmpResult = res,
                    ouiCachedCount = macLookup.cachedCount()
                )
            }
        }
    }

    // ---- Atajos entre pestañas ----
    fun sendToPing(ip: String) {
        _state.update { it.copy(activeTab = AppTab.LATENCY, pingTarget = ip, mtrTarget = ip) }
        startPing(ip)
    }

    fun sendToSnmpTarget(macOrIp: String) {
        _state.update { it.copy(activeTab = AppTab.SNMP_L2, snmpTarget = macOrIp) }
    }

    fun sendToSnmpSeed(ip: String) {
        _state.update { it.copy(activeTab = AppTab.SNMP_L2, snmpSeedIp = ip) }
    }

    // ---- Informe Markdown compartible ----
    fun buildShareableReport(): String {
        val st = _state.value
        val sb = StringBuilder()
        sb.appendLine("# Informe de Diagnóstico — The Other Side (Android)")
        sb.appendLine()
        st.linkInfo?.let { link ->
            sb.appendLine("## Enlace activo")
            sb.appendLine("- Tipo: ${link.transportType}")
            sb.appendLine("- Interfaz: ${link.interfaceName ?: "N/D"}")
            sb.appendLine("- IPv4: ${link.ipv4 ?: "N/D"} (${link.subnetCidr ?: "—"})")
            sb.appendLine("- Gateway: ${link.gateway ?: "N/D"}")
            sb.appendLine("- DNS: ${link.dnsServers.joinToString(", ").ifEmpty { "—" }}")
            sb.appendLine()
        }
        if (st.lanHosts.isNotEmpty()) {
            sb.appendLine("## Equipos LAN descubiertos (${st.lanHosts.size})")
            st.lanHosts.take(40).forEach { h ->
                sb.appendLine("- `${h.ip}` | MAC: `${h.mac ?: "—"}` | ${h.vendor ?: h.hostname ?: "—"} | Puertos: ${h.openPorts.joinToString(",")}")
            }
            sb.appendLine()
        }
        st.pingSamples.lastOrNull()?.let { p ->
            sb.appendLine("## Latencia hacia `${p.target}`")
            sb.appendLine("- Enviados: ${p.sent}, Pérdida: ${p.lossPct}%, Media: ${p.avgMs ?: "—"} ms, Jitter: ${p.jitterMs ?: "—"} ms")
            sb.appendLine()
        }
        st.mtrResult?.let { mtr ->
            sb.appendLine("## Traceroute hacia `${mtr.target}` (${mtr.hops.size} saltos)")
            mtr.hops.forEach { h ->
                sb.appendLine("${h.hop}. `${h.ip ?: "* * *"}` — media ${h.avgMs ?: "—"} ms (pérdida ${h.lossPct}%)")
            }
            sb.appendLine()
        }
        st.snmpResult?.let { snmp ->
            sb.appendLine("## Traza L2 SNMP (MAC `${snmp.targetMac}` — ${snmp.targetVendor})")
            sb.appendLine("- Saltos: ${snmp.totalSwitchHops} | Puerto final: ${snmp.endpointSwitch ?: "—"} :: ${snmp.endpointPort ?: "—"}")
            snmp.hops.forEach { sh ->
                sb.appendLine("${sh.hopIndex}. ${sh.sysName ?: sh.switchIp} (${sh.switchIp}) -> `${sh.egressPort ?: "—"}` VLAN ${sh.vlanId ?: "—"} Err RX/TX ${sh.egressInErrors ?: 0}/${sh.egressOutErrors ?: 0}")
            }
        }
        return sb.toString()
    }

    override fun onCleared() {
        super.onCleared()
        pingJob?.cancel()
        mtrJob?.cancel()
        lanJob?.cancel()
    }
}
