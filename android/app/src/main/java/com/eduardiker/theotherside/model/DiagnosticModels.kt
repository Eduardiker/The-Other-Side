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
    val isGateway: Boolean = false
)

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
