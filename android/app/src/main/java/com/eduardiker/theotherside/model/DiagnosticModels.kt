package com.eduardiker.theotherside.model

enum class MacSource(val label: String) {
    SPECIAL("Protocolo L2"),
    CACHE("Caché local"),
    BUILTIN("Base integrada"),
    ONLINE("Internet (API)"),
    UNKNOWN("No encontrado")
}

data class MacLookupResult(
    val query: String,
    val mac: String,
    val ouiPrefix: String,
    val vendor: String,
    val source: MacSource,
    val isValid: Boolean = true,
    val isMulticast: Boolean = false,
    val isLocallyAdministered: Boolean = false,
    val deviceHint: String? = null,
    val notes: List<String> = emptyList()
)

data class ActiveLinkInfo(
    val isConnected: Boolean,
    val transportType: String, // Ethernet USB-C, Wi-Fi, Datos móviles, Sin conexión
    val interfaceName: String?,
    val ipv4: String?,
    val prefixLength: Int?,
    val subnetCidr: String?,
    val gateway: String?,
    val dnsServers: List<String>,
    val downstreamKbps: Int?,
    val upstreamKbps: Int?,
    val wifiLinkSpeedMbps: Int?,
    val wifiRssiDbm: Int?,
    val wifiFrequencyMhz: Int?,
    val mtu: Int?,
    val localMac: String?,
    val hints: List<String>
)

data class LanHost(
    val ip: String,
    val hostname: String?,
    val mac: String?,
    val vendor: String?,
    val rttMs: Double?,
    val openPorts: List<Int>,
    val isGateway: Boolean = false,
    val netbiosName: String? = null,
    val netbiosDomain: String? = null,
    val snmpSysName: String? = null,
    val snmpSysDescr: String? = null,
    val snmpCommunity: String? = null,
    val deviceType: String = "Host LAN",
    val risk: RiskLevel = RiskLevel.OK,
    val highlights: List<String> = emptyList()
) {
    val displayName: String?
        get() = snmpSysName ?: netbiosName ?: hostname
}

data class PingSample(
    val seq: Int,
    val target: String,
    val resolvedIp: String?,
    val success: Boolean,
    val rttMs: Double?,
    val ttl: Int?,
    val sent: Int,
    val received: Int,
    val lossPct: Double,
    val minMs: Double?,
    val avgMs: Double?,
    val maxMs: Double?,
    val jitterMs: Double?,
    val error: String? = null
)

data class TracerouteHop(
    val hop: Int,
    val ip: String?,
    val hostname: String?,
    val sent: Int,
    val received: Int,
    val lossPct: Double,
    val lastMs: Double?,
    val avgMs: Double?,
    val minMs: Double?,
    val maxMs: Double?,
    val jitterMs: Double?,
    val isTimeout: Boolean
)

data class TracerouteResult(
    val target: String,
    val resolvedIp: String?,
    val reached: Boolean,
    val hops: List<TracerouteHop>,
    val warnings: List<String> = emptyList()
)

enum class NextHopType {
    SWITCH, ENDPOINT, UNKNOWN, LOOP, ERROR
}

data class SnmpSwitchHop(
    val hopIndex: Int,
    val switchIp: String,
    val sysName: String?,
    val sysDescr: String?,
    val egressIfIndex: Int?,
    val egressPort: String?,
    val egressSpeedMbps: Int?,
    val egressOperStatus: String?,
    val egressInErrors: Int?,
    val egressOutErrors: Int?,
    val vlanId: Int?,
    val nextHopType: NextHopType,
    val nextDeviceName: String?,
    val nextDeviceIp: String?,
    val nextDevicePort: String?,
    val discoveryProtocol: String, // LLDP, CDP, FDB, NONE
    val notes: List<String> = emptyList()
)

data class SnmpTraceResult(
    val targetInput: String,
    val targetMac: String?,
    val targetVendor: String?,
    val seedSwitchIp: String,
    val totalSwitchHops: Int,
    val reachedEndpointPort: Boolean,
    val endpointSwitch: String?,
    val endpointPort: String?,
    val hops: List<SnmpSwitchHop>,
    val warnings: List<String> = emptyList()
)

// ---------------------------------------------------------------------------
// Ciberseguridad defensiva, CIDR, HTTP/SSL, Path-MTU y Wake-on-LAN
// ---------------------------------------------------------------------------

enum class RiskLevel(val label: String, val weight: Int, val order: Int) {
    CRITICO("CRITICO", 40, 0),
    ALTO("ALTO", 20, 1),
    MEDIO("MEDIO", 8, 2),
    BAJO("BAJO", 3, 3),
    INFO("INFO", 0, 4),
    OK("OK", 0, 5)
}

data class SecurityFinding(
    val port: Int,
    val protocol: String,
    val service: String,
    val severity: RiskLevel,
    val evidence: String?,
    val reason: String,
    val remediation: String
)

data class HostSecurityAudit(
    val target: String,
    val resolvedIp: String?,
    val overallRisk: RiskLevel,
    val riskScore: Int,
    val durationMs: Long,
    val findings: List<SecurityFinding>,
    val hardeningSnippet: String? = null,
    val error: String? = null
)

data class LanSecurityAudit(
    val scope: String,
    val hostsChecked: Int,
    val durationMs: Long,
    val hosts: List<HostSecurityAudit>,
    val hardeningSnippet: String? = null
)

data class SubnetSplitItem(
    val cidr: String,
    val range: String,
    val broadcast: String
)

data class SubnetCalcResult(
    val input: String,
    val cidr: String,
    val network: String,
    val broadcast: String,
    val netmask: String,
    val wildcard: String,
    val prefix: Int,
    val firstUsable: String,
    val lastUsable: String,
    val usableHosts: Long,
    val scope: String,
    val subnets: List<SubnetSplitItem> = emptyList()
)

data class HttpTlsResult(
    val url: String,
    val resolvedIp: String?,
    val statusCode: Int?,
    val server: String?,
    val title: String?,
    val tcpMs: Double?,
    val tlsMs: Double?,
    val ttfbMs: Double?,
    val certCn: String?,
    val certIssuer: String?,
    val certNotAfter: String?,
    val certDaysLeft: Long?,
    val error: String? = null
)

data class PathMtuResult(
    val target: String,
    val resolvedIp: String?,
    val pathMtu: Int?,
    val maxPayload: Int?,
    val recommendedMss: Int?,
    val diagnosis: String,
    val isWarning: Boolean = false,
    val probesCount: Int = 0,
    val error: String? = null
)

data class WolResult(
    val mac: String,
    val broadcastIp: String,
    val port: Int,
    val success: Boolean,
    val message: String
)
