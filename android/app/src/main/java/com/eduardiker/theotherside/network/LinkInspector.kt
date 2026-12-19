package com.eduardiker.theotherside.network

import android.content.Context
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.net.wifi.WifiManager
import com.eduardiker.theotherside.model.ActiveLinkInfo
import java.net.Inet4Address
import java.net.NetworkInterface

/**
 * Inspecciona la interfaz activa en Android (adaptador USB-C a Ethernet o Wi-Fi)
 * utilizando ConnectivityManager, LinkProperties y NetworkInterface sin requerir root.
 */
object LinkInspector {

    @Suppress("DEPRECATION")
    fun inspect(context: Context): ActiveLinkInfo {
        val cm = context.getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager
        val activeNet = cm?.activeNetwork
        val caps = activeNet?.let { cm.getNetworkCapabilities(it) }
        val linkProps = activeNet?.let { cm.getLinkProperties(it) }

        if (activeNet == null || caps == null || linkProps == null) {
            return ActiveLinkInfo(
                isConnected = false,
                transportType = "Sin conexión",
                interfaceName = null,
                ipv4 = null,
                prefixLength = null,
                subnetCidr = null,
                gateway = null,
                dnsServers = emptyList(),
                downstreamKbps = null,
                upstreamKbps = null,
                wifiLinkSpeedMbps = null,
                wifiRssiDbm = null,
                wifiFrequencyMhz = null,
                mtu = null,
                localMac = null,
                hints = listOf("Sin interfaz activa. Conecta un adaptador USB-C Ethernet RJ-45 o conéctate a una red Wi-Fi.")
            )
        }

        val transport = when {
            caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET) -> "Ethernet (USB-C / RJ-45)"
            caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) -> "Wi-Fi"
            caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) -> "Datos móviles"
            caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN) -> "VPN"
            else -> "Red activa"
        }

        val ipv4Link = linkProps.linkAddresses.firstOrNull { it.address is Inet4Address }
        val ipv4 = ipv4Link?.address?.hostAddress
        val prefixLen = ipv4Link?.prefixLength
        val subnetCidr = if (ipv4 != null && prefixLen != null) {
            computeNetworkCidr(ipv4, prefixLen)
        } else {
            null
        }

        val gateway = linkProps.routes
            .firstOrNull { it.isDefaultRoute && it.gateway is Inet4Address }
            ?.gateway?.hostAddress
            ?: linkProps.routes.firstOrNull { it.gateway is Inet4Address && it.gateway?.hostAddress != "0.0.0.0" }
                ?.gateway?.hostAddress

        val dnsServers = linkProps.dnsServers.mapNotNull { it.hostAddress }.distinct()
        val ifaceName = linkProps.interfaceName

        var mtu: Int? = null
        var localMac: String? = null
        if (ifaceName != null) {
            try {
                val nif = NetworkInterface.getByName(ifaceName)
                if (nif != null) {
                    mtu = nif.mtu
                    val hw = nif.hardwareAddress
                    if (hw != null && hw.size == 6) {
                        localMac = hw.joinToString(":") { "%02X".format(it) }
                    }
                }
            } catch (_: Exception) {
                // Restricción de privacidad de MAC en Android 11+
            }
        }

        var wifiSpeed: Int? = null
        var wifiRssi: Int? = null
        var wifiFreq: Int? = null
        if (caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI)) {
            try {
                val wm = context.applicationContext.getSystemService(Context.WIFI_SERVICE) as? WifiManager
                val info = wm?.connectionInfo
                if (info != null) {
                    if (info.linkSpeed > 0) wifiSpeed = info.linkSpeed
                    if (info.rssi in -120..-1) wifiRssi = info.rssi
                    if (info.frequency > 0) wifiFreq = info.frequency
                }
            } catch (_: Exception) {
                // ignore
            }
        }

        val hints = mutableListOf<String>()
        if (caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET)) {
            hints.add("Adaptador Ethernet detectado en '$ifaceName'. Puedes lanzar Ping/MTR, escáner LAN y traza SNMP L2 directamente por el cable.")
        }
        if (wifiRssi != null && wifiRssi < -75) {
            hints.add("Señal Wi-Fi débil ($wifiRssi dBm): puede provocar jitter alto o pérdidas de paquetes.")
        }
        if (gateway == null) {
            hints.add("No se ha detectado puerta de enlace IPv4 por defecto (¿red aislada sin router o DHCP incompleto?).")
        }
        if (localMac == null) {
            hints.add("Android restringe la lectura de la MAC local y `/proc/net/arp` sin root; usa SNMP contra el switch para leer tablas MAC completas.")
        }

        return ActiveLinkInfo(
            isConnected = true,
            transportType = transport,
            interfaceName = ifaceName,
            ipv4 = ipv4,
            prefixLength = prefixLen,
            subnetCidr = subnetCidr,
            gateway = gateway,
            dnsServers = dnsServers,
            downstreamKbps = caps.linkDownstreamBandwidthKbps.takeIf { it > 0 },
            upstreamKbps = caps.linkUpstreamBandwidthKbps.takeIf { it > 0 },
            wifiLinkSpeedMbps = wifiSpeed,
            wifiRssiDbm = wifiRssi,
            wifiFrequencyMhz = wifiFreq,
            mtu = mtu,
            localMac = localMac,
            hints = hints
        )
    }

    fun computeNetworkCidr(ipv4: String, prefixLen: Int): String? {
        val parts = ipv4.split(".").mapNotNull { it.toIntOrNull() }
        if (parts.size != 4) return null
        val ipInt = (parts[0] shl 24) or (parts[1] shl 16) or (parts[2] shl 8) or parts[3]
        val safePrefix = prefixLen.coerceIn(1, 32)
        val mask = if (safePrefix == 0) 0 else (-1 shl (32 - safePrefix))
        val netInt = ipInt and mask
        val netIp = listOf(
            (netInt ushr 24) and 0xFF,
            (netInt ushr 16) and 0xFF,
            (netInt ushr 8) and 0xFF,
            netInt and 0xFF
        ).joinToString(".")
        return "$netIp/$safePrefix"
    }
}
