package com.eduardiker.theotherside.ui

import android.app.Application
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import com.eduardiker.theotherside.model.ActiveLinkInfo
import com.eduardiker.theotherside.model.HostSecurityAudit
import com.eduardiker.theotherside.model.HttpTlsResult
import com.eduardiker.theotherside.model.LanHost
import com.eduardiker.theotherside.model.LanSecurityAudit
import com.eduardiker.theotherside.model.MacLookupResult
import com.eduardiker.theotherside.model.PathMtuResult
import com.eduardiker.theotherside.model.PingSample
import com.eduardiker.theotherside.model.RiskLevel
import com.eduardiker.theotherside.model.SnmpTraceResult
import com.eduardiker.theotherside.model.SubnetCalcResult
import com.eduardiker.theotherside.model.TracerouteHop
import com.eduardiker.theotherside.model.TracerouteResult
import com.eduardiker.theotherside.model.WolResult
import com.eduardiker.theotherside.network.FieldTools
import com.eduardiker.theotherside.network.LanScanner
import com.eduardiker.theotherside.network.LatencyEngine
import com.eduardiker.theotherside.network.LinkInspector
import com.eduardiker.theotherside.network.MacOuiLookup
import com.eduardiker.theotherside.network.SecurityAuditor
import com.eduardiker.theotherside.network.SnmpL2Tracer
import kotlinx.coroutines.Job
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch

enum class AppTab(val title: String) {
    LINK_LAN("LAN 360°"),
    CIBER("Ciber"),
    MAC_OUI("MAC/OUI"),
    LATENCY("Ping/MTU"),
    TOOLS("Herram.")
}

enum class ToolsSubTab(val label: String) {
    SNMP_L2("SNMP L2"),
    CIDR("CIDR"),
    HTTP_SSL("HTTP/SSL"),
    WOL("WoL")
}

data class UiState(
    val activeTab: AppTab = AppTab.LINK_LAN,
    val activeToolsSubTab: ToolsSubTab = ToolsSubTab.SNMP_L2,
    val darkTheme: Boolean? = null,
    val linkInfo: ActiveLinkInfo? = null,

    // Perfilador Masivo LAN 360°
    val lanScopeInput: String = "",
    val lanSnmpCommunity: String = "public",
    val isScanningLan: Boolean = false,
    val lanScanProgress: Float = 0f,
    val lanHosts: List<LanHost> = emptyList(),
    val lanFilter: String = "",

    // Ciber / Auditoría defensiva
    val ciberLanMode: Boolean = true,
    val ciberTarget: String = "",
    val ciberCheckSnmp: Boolean = true,
    val isAuditingCiber: Boolean = false,
    val ciberProgress: Float = 0f,
    val ciberHostResult: HostSecurityAudit? = null,
    val ciberLanResult: LanSecurityAudit? = null,

    // MAC / OUI
    val macInput: String = "",
    val macAllowOnline: Boolean = true,
    val isLookingUpMac: Boolean = false,
    val macResults: List<MacLookupResult> = emptyList(),
    val ouiBuiltinCount: Int = 0,
    val ouiCachedCount: Int = 0,

    // Ping, MTR y Path-MTU
    val pingTarget: String = "1.1.1.1",
    val isPinging: Boolean = false,
    val pingSamples: List<PingSample> = emptyList(),
    val pingError: String? = null,
    val mtrTarget: String = "1.1.1.1",
    val mtrMaxHops: Int = 15,
    val isTracingMtr: Boolean = false,
    val mtrLiveHops: List<TracerouteHop> = emptyList(),
    val mtrResult: TracerouteResult? = null,
    val mtuTarget: String = "1.1.1.1",
    val isCheckingMtu: Boolean = false,
    val pathMtuResult: PathMtuResult? = null,

    // SNMP L2
    val snmpSeedIp: String = "",
    val snmpTarget: String = "",
    val snmpCommunity: String = "public",
    val snmpPort: String = "161",
    val snmpMaxHops: String = "10",
    val isTracingSnmp: Boolean = false,
    val snmpResult: SnmpTraceResult? = null,
    val snmpError: String? = null,

    // Calculadora CIDR
    val cidrInput: String = "192.168.1.0/24",
    val cidrSplitPrefix: String = "",
    val cidrResult: SubnetCalcResult? = null,
    val cidrError: String? = null,

    // HTTP / SSL
    val httpUrlInput: String = "https://google.com",
    val isInspectingHttp: Boolean = false,
    val httpTlsResult: HttpTlsResult? = null,

    // Wake-on-LAN
    val wolMacInput: String = "",
    val wolBroadcastInput: String = "255.255.255.255",
    val wolResult: WolResult? = null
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
    private var ciberJob: Job? = null

    init {
        refreshLinkInfo()
    }

    fun selectTab(tab: AppTab) = _state.update { it.copy(activeTab = tab) }
    fun selectToolsSubTab(sub: ToolsSubTab) = _state.update { it.copy(activeToolsSubTab = sub) }
    fun toggleTheme(currentlyDark: Boolean) = _state.update { it.copy(darkTheme = !currentlyDark) }

    fun refreshLinkInfo() {
        val info = LinkInspector.inspect(getApplication())
        val default24 = info.ipv4?.let { ip ->
            val p = ip.split(".")
            if (p.size == 4) "${p[0]}.${p[1]}.${p[2]}.0/24" else ""
        }.orEmpty()

        _state.update { cur ->
            cur.copy(
                linkInfo = info,
                lanScopeInput = cur.lanScopeInput.ifBlank { default24 },
                ciberTarget = cur.ciberTarget.ifBlank { if (cur.ciberLanMode) default24 else info.gateway.orEmpty() },
                snmpSeedIp = cur.snmpSeedIp.ifBlank { info.gateway.orEmpty() },
                ouiCachedCount = macLookup.cachedCount()
            )
        }
    }

    // ---- Perfilador Masivo LAN 360° ----
    fun updateLanScope(v: String) = _state.update { it.copy(lanScopeInput = v) }
    fun updateLanSnmpCommunity(v: String) = _state.update { it.copy(lanSnmpCommunity = v) }
    fun updateLanFilter(text: String) = _state.update { it.copy(lanFilter = text) }

    fun startLanScan() {
        val info = _state.value.linkInfo ?: LinkInspector.inspect(getApplication())
        val scope = _state.value.lanScopeInput.trim().ifBlank {
            info.ipv4?.let { ip ->
                val p = ip.split(".")
                if (p.size == 4) "${p[0]}.${p[1]}.${p[2]}.0/24" else ""
            }.orEmpty()
        }
        if (scope.isBlank()) return

        val comm = _state.value.lanSnmpCommunity.trim().ifBlank { null }
        lanJob?.cancel()
        lanJob = viewModelScope.launch {
            _state.update { it.copy(isScanningLan = true, lanScanProgress = 0.02f) }
            val hosts = LanScanner.scanTargets(
                rawScope = scope,
                localIpv4 = info.ipv4,
                gatewayIp = info.gateway,
                macLookup = macLookup,
                snmpCommunity = comm
            ) { done, total ->
                _state.update { it.copy(lanScanProgress = done.toFloat() / total.toFloat()) }
            }
            _state.update { it.copy(isScanningLan = false, lanScanProgress = 1f, lanHosts = hosts) }
        }
    }

    // ---- Ciber / Auditoría defensiva ----
    fun updateCiberMode(lanMode: Boolean) {
        _state.update { cur ->
            val info = cur.linkInfo
            val suggested = if (lanMode) {
                cur.lanScopeInput.ifBlank {
                    info?.ipv4?.split(".")?.takeIf { it.size == 4 }?.let { "${it[0]}.${it[1]}.${it[2]}.0/24" }.orEmpty()
                }
            } else {
                info?.gateway ?: cur.ciberTarget
            }
            cur.copy(ciberLanMode = lanMode, ciberTarget = suggested)
        }
    }

    fun updateCiberTarget(v: String) = _state.update { it.copy(ciberTarget = v) }
    fun updateCiberCheckSnmp(v: Boolean) = _state.update { it.copy(ciberCheckSnmp = v) }

    fun runCiberAudit() {
        val st = _state.value
        val target = st.ciberTarget.trim()
        if (target.isEmpty()) return
        ciberJob?.cancel()
        ciberJob = viewModelScope.launch {
            _state.update { it.copy(isAuditingCiber = true, ciberProgress = 0f) }
            if (st.ciberLanMode) {
                val res = SecurityAuditor.auditLan(
                    rawScope = target,
                    checkSnmpDefaults = st.ciberCheckSnmp
                ) { done, total ->
                    _state.update { it.copy(ciberProgress = done.toFloat() / total.toFloat()) }
                }
                _state.update { it.copy(isAuditingCiber = false, ciberProgress = 1f, ciberLanResult = res) }
            } else {
                val res = SecurityAuditor.auditHost(
                    target = target,
                    checkSnmpDefaults = st.ciberCheckSnmp
                )
                _state.update { it.copy(isAuditingCiber = false, ciberHostResult = res) }
            }
        }
    }

    fun sendToCiberHost(ip: String) {
        _state.update {
            it.copy(
                activeTab = AppTab.CIBER,
                ciberLanMode = false,
                ciberTarget = ip
            )
        }
        runCiberAudit()
    }

    // ---- MAC / OUI ----
    fun updateMacInput(value: String) = _state.update { it.copy(macInput = value) }
    fun updateMacOnline(allow: Boolean) = _state.update { it.copy(macAllowOnline = allow) }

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

    // ---- Ping, MTR y Path-MTU ----
    fun updatePingTarget(value: String) = _state.update { it.copy(pingTarget = value) }
    fun updateMtrTarget(value: String) = _state.update { it.copy(mtrTarget = value) }
    fun updateMtuTarget(value: String) = _state.update { it.copy(mtuTarget = value) }

    fun togglePing() {
        if (_state.value.isPinging) stopPing() else startPing(_state.value.pingTarget)
    }

    fun startPing(target: String) {
        val trimmed = target.trim()
        if (trimmed.isEmpty()) return
        pingJob?.cancel()
        _state.update {
            it.copy(pingTarget = trimmed, isPinging = true, pingSamples = emptyList(), pingError = null)
        }
        pingJob = viewModelScope.launch {
            try {
                LatencyEngine.streamPing(trimmed, intervalMs = 1000L).collect { sample ->
                    _state.update { cur -> cur.copy(pingSamples = (cur.pingSamples + sample).takeLast(60)) }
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
                        mtrResult = TracerouteResult(target, null, false, emptyList(), listOf(e.message ?: "Error"))
                    )
                }
            }
        }
    }

    fun runPathMtu() {
        val target = _state.value.mtuTarget.trim()
        if (target.isEmpty()) return
        viewModelScope.launch {
            _state.update { it.copy(isCheckingMtu = true, pathMtuResult = null) }
            val res = FieldTools.discoverPathMtu(target)
            _state.update { it.copy(isCheckingMtu = false, pathMtuResult = res) }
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
                it.copy(isTracingSnmp = false, snmpResult = res, ouiCachedCount = macLookup.cachedCount())
            }
        }
    }

    // ---- CIDR, HTTP/SSL y Wake-on-LAN ----
    fun updateCidrInput(v: String) = _state.update { it.copy(cidrInput = v) }
    fun updateCidrSplit(v: String) = _state.update { it.copy(cidrSplitPrefix = v) }

    fun runCidrCalc() {
        val st = _state.value
        val split = st.cidrSplitPrefix.trim().removePrefix("/").toIntOrNull()
        try {
            val res = FieldTools.calculateSubnet(st.cidrInput, split)
            _state.update { it.copy(cidrResult = res, cidrError = null) }
        } catch (e: Exception) {
            _state.update { it.copy(cidrError = e.message ?: "Error en cálculo CIDR") }
        }
    }

    fun updateHttpUrl(v: String) = _state.update { it.copy(httpUrlInput = v) }

    fun runHttpTlsInspect() {
        val url = _state.value.httpUrlInput.trim()
        if (url.isEmpty()) return
        viewModelScope.launch {
            _state.update { it.copy(isInspectingHttp = true, httpTlsResult = null) }
            val res = FieldTools.inspectHttpTls(url)
            _state.update { it.copy(isInspectingHttp = false, httpTlsResult = res) }
        }
    }

    fun updateWolMac(v: String) = _state.update { it.copy(wolMacInput = v) }
    fun updateWolBroadcast(v: String) = _state.update { it.copy(wolBroadcastInput = v) }

    fun runSendWol() {
        val st = _state.value
        viewModelScope.launch {
            val res = FieldTools.sendWakeOnLan(st.wolMacInput, st.wolBroadcastInput)
            _state.update { it.copy(wolResult = res) }
        }
    }

    // ---- Atajos entre pestañas ----
    fun sendToPing(ip: String) {
        _state.update { it.copy(activeTab = AppTab.LATENCY, pingTarget = ip, mtrTarget = ip, mtuTarget = ip) }
        startPing(ip)
    }

    fun sendToSnmpTarget(macOrIp: String) {
        _state.update { it.copy(activeTab = AppTab.TOOLS, activeToolsSubTab = ToolsSubTab.SNMP_L2, snmpTarget = macOrIp) }
    }

    fun sendToSnmpSeed(ip: String) {
        _state.update { it.copy(activeTab = AppTab.TOOLS, activeToolsSubTab = ToolsSubTab.SNMP_L2, snmpSeedIp = ip) }
    }

    // ---- Informe Markdown + Mermaid y CSV Excel compartibles ----
    fun buildShareableCsv(): String {
        val sb = StringBuilder()
        sb.appendLine("IP;RTT_ms;Nombre;Tipo;MAC;Fabricante;SNMP;Puertos_TCP;Riesgo")
        _state.value.lanHosts.forEach { h ->
            val rtt = h.rttMs?.toString() ?: ""
            val ports = h.openPorts.joinToString(",")
            sb.appendLine("${h.ip};$rtt;${h.displayName ?: ""};${h.deviceType};${h.mac ?: ""};${h.vendor ?: ""};${h.snmpCommunity ?: ""};$ports;${h.risk.label}")
        }
        return sb.toString()
    }

    fun buildShareableReport(): String {
        val st = _state.value
        val sb = StringBuilder()
        sb.appendLine("# Informe de Diagnóstico — The Other Side (Android v0.7)")
        sb.appendLine()
        st.linkInfo?.let { link ->
            sb.appendLine("## Enlace activo")
            sb.appendLine("- Tipo: ${link.transportType} (`${link.interfaceName ?: "N/D"}`)")
            sb.appendLine("- IPv4: `${link.ipv4 ?: "N/D"}` (${link.subnetCidr ?: "—"}) · Gateway: `${link.gateway ?: "N/D"}` · MTU: `${link.mtu ?: "—"}`")
            sb.appendLine("- DNS: ${link.dnsServers.joinToString(", ").ifEmpty { "—" }}")
            sb.appendLine()
        }
        if (st.lanHosts.isNotEmpty()) {
            sb.appendLine("## Perfilado LAN 360° (${st.lanHosts.size} equipos)")
            sb.appendLine("| IP | Riesgo | Tipo / Nombre | MAC / Fabricante | Puertos |")
            sb.appendLine("|---|---|---|---|---|")
            st.lanHosts.take(50).forEach { h ->
                val name = listOfNotNull(h.deviceType, h.displayName).joinToString(" · ")
                val macFab = listOfNotNull(h.mac, h.vendor).joinToString(" · ").ifBlank { "—" }
                val ports = h.openPorts.joinToString(",")
                sb.appendLine("| `${h.ip}` | **${h.risk.label}** | $name | $macFab | $ports |")
            }
            sb.appendLine()
        }
        st.ciberHostResult?.let { c ->
            sb.appendLine("## Auditoría Ciber — `${c.resolvedIp ?: c.target}` (`${c.overallRisk.label}` ${c.riskScore}/100)")
            c.findings.forEach { f ->
                sb.appendLine("- **[${f.severity.label}]** `${f.port}/${f.protocol.lowercase()}` ${f.service}: ${f.remediation}")
            }
            sb.appendLine()
        }
        st.ciberLanResult?.let { lan ->
            sb.appendLine("## Auditoría Ciber LAN (`${lan.scope}` — ${lan.hosts.size}/${lan.hostsChecked} con hallazgos)")
            lan.hosts.forEach { h ->
                val svcs = h.findings.joinToString(", ") { "${it.service}(${it.port})" }
                sb.appendLine("- `${h.resolvedIp ?: h.target}` **[${h.overallRisk.label}]**: $svcs")
            }
            lan.hardeningSnippet?.let {
                sb.appendLine("```")
                sb.appendLine(it)
                sb.appendLine("```")
            }
            sb.appendLine()
        }
        st.pathMtuResult?.let { m ->
            sb.appendLine("## Path-MTU (`${m.target}`)")
            sb.appendLine("- MTU: `${m.pathMtu ?: "N/D"} B` · MSS rec.: `${m.recommendedMss ?: "—"} B` · ${m.diagnosis}")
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
            sb.appendLine()
        }
        st.httpTlsResult?.let { h ->
            sb.appendLine("## Inspector HTTP / SSL (`${h.url}`)")
            sb.appendLine("- HTTP `${h.statusCode ?: "—"}` · Cert CN `${h.certCn ?: "—"}` · Expira `${h.certNotAfter ?: "—"}` (${h.certDaysLeft ?: "—"} días)")
            sb.appendLine()
        }

        // Diagrama de topología Mermaid automático
        val link = st.linkInfo
        if (link?.ipv4 != null || st.lanHosts.isNotEmpty() || st.snmpResult != null) {
            sb.appendLine("## Mapa de Topología (Mermaid)")
            sb.appendLine("```mermaid")
            sb.appendLine("flowchart LR")
            sb.appendLine("    mobile[\"Android | ${link?.transportType ?: "Red"} | ${link?.ipv4 ?: "N/D"}\"]")
            val gw = link?.gateway
            if (!gw.isNullOrBlank()) {
                sb.appendLine("    gw[\"Gateway | $gw\"]")
                sb.appendLine("    mobile --> gw")
            }
            val anchor = if (!gw.isNullOrBlank()) "gw" else "mobile"
            st.lanHosts.filter { it.ip != gw }.take(8).forEachIndexed { idx, h ->
                val riskTag = if (h.risk != RiskLevel.OK && h.risk != RiskLevel.INFO) " | ${h.risk.label}" else ""
                sb.appendLine("    h$idx[\"${h.ip} | ${h.deviceType}$riskTag\"]")
                sb.appendLine("    $anchor --- h$idx")
            }
            sb.appendLine("```")
        }
        return sb.toString()
    }

    override fun onCleared() {
        super.onCleared()
        pingJob?.cancel()
        mtrJob?.cancel()
        lanJob?.cancel()
        ciberJob?.cancel()
    }
}
