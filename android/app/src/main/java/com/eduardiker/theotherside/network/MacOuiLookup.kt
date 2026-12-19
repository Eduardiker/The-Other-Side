package com.eduardiker.theotherside.network

import android.content.Context
import android.content.SharedPreferences
import com.eduardiker.theotherside.model.MacLookupResult
import com.eduardiker.theotherside.model.MacSource
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import org.json.JSONObject
import java.net.HttpURLConnection
import java.net.URL

interface OuiCacheStore {
    fun get(ouiPrefix: String): String?
    fun put(ouiPrefix: String, vendor: String)
    fun count(): Int
}

class SharedPrefsOuiCacheStore(private val prefs: SharedPreferences) : OuiCacheStore {
    override fun get(ouiPrefix: String): String? = prefs.getString(ouiPrefix, null)
    override fun put(ouiPrefix: String, vendor: String) {
        prefs.edit().putString(ouiPrefix, vendor).apply()
    }
    override fun count(): Int = prefs.all.size
}

class InMemoryOuiCacheStore : OuiCacheStore {
    private val map = linkedMapOf<String, String>()
    override fun get(ouiPrefix: String): String? = map[ouiPrefix]
    override fun put(ouiPrefix: String, vendor: String) {
        map[ouiPrefix] = vendor
    }
    override fun count(): Int = map.size
}

class MacOuiLookup(
    private val builtinOui: Map<String, String>,
    private val cacheStore: OuiCacheStore = InMemoryOuiCacheStore()
) {
    companion object {
        private val NON_HEX = Regex("[^0-9A-Fa-f]")
        private val MAC_EXTRACT_RE = Regex(
            """\b(?:[0-9a-fA-F]{2}[:-]){5}[0-9a-fA-F]{2}\b|\b(?:[0-9a-fA-F]{4}\.){2}[0-9a-fA-F]{4}\b|\b[0-9a-fA-F]{12}\b|\b(?:[0-9a-fA-F]{2}[:-]){2}[0-9a-fA-F]{2}\b"""
        )

        private val SPECIAL_MACS: Map<String, Pair<String, String>> = mapOf(
            "FF:FF:FF:FF:FF:FF" to ("Broadcast Ethernet (L2)" to "Trama de difusión a toda la VLAN"),
            "01:80:C2:00:00:0E" to ("IEEE 802.1AB LLDP" to "Descubrimiento de vecinos (switch/AP)"),
            "01:80:C2:00:00:00" to ("IEEE 802.1D STP / RSTP" to "Spanning Tree Protocol"),
            "01:80:C2:00:00:02" to ("IEEE 802.3ad LACP" to "Agregación de enlaces (Port-Channel)"),
            "01:80:C2:00:00:03" to ("IEEE 802.1X PAE" to "Autenticación de puerto NAC/802.1X"),
            "01:00:0C:CC:CC:CC" to ("Cisco CDP / VTP / UDLD" to "Protocolo propietario de switch Cisco"),
            "01:00:0C:CC:CC:CD" to ("Cisco PVST+" to "Spanning Tree por VLAN de Cisco")
        )

        private val VENDOR_HINTS: List<Pair<List<String>, String>> = listOf(
            listOf("cisco", "juniper", "aruba", "arista", "extreme", "mikrotik", "routerboard", "ubiquiti", "h3c", "ruckus", "zyxel", "netgear", "tp-link", "d-link", "meraki", "fortinet", "palo alto", "watchguard") to "Equipo de red (Switch / Router / AP / Firewall)",
            listOf("yealink", "polycom", "poly", "grandstream", "avaya", "mitel", "aastra", "snom") to "Teléfono IP / VoIP",
            listOf("axis", "hikvision", "dahua", "hanwha", "bosch", "vivotek") to "Cámara IP / CCTV",
            listOf("brother", "xerox", "ricoh", "epson", "zebra", "lexmark", "kyocera") to "Impresora / Etiquetadora de red",
            listOf("apc", "schneider", "eaton", "vertiv") to "SAI / UPS / PDU gestionada",
            listOf("vmware", "qemu", "virtualbox", "parallels", "xensource", "hyper-v") to "Máquina Virtual / Hipervisor",
            listOf("synology", "qnap", "netapp", "super micro", "supermicro") to "Servidor / NAS",
            listOf("siemens", "rockwell", "advantech", "moxa") to "Equipo Industrial / PLC / OT",
            listOf("raspberry pi", "espressif") to "SBC / Dispositivo IoT"
        )

        fun fromContext(context: Context): MacOuiLookup {
            val map = linkedMapOf<String, String>()
            try {
                val raw = context.assets.open("oui_builtin.json").bufferedReader().use { it.readText() }
                val json = JSONObject(raw)
                val keys = json.keys()
                while (keys.hasNext()) {
                    val k = keys.next()
                    map[k.uppercase()] = json.getString(k)
                }
            } catch (_: Exception) {
                // fallback vacío
            }
            val prefs = context.getSharedPreferences("tos_oui_cache", Context.MODE_PRIVATE)
            return MacOuiLookup(map, SharedPrefsOuiCacheStore(prefs))
        }

        fun normalizeMac(raw: String): Pair<String, String>? {
            val cleaned = NON_HEX.replace(raw, "").uppercase()
            return when (cleaned.length) {
                12 -> {
                    val octets = (0 until 12 step 2).map { cleaned.substring(it, it + 2) }
                    val mac = octets.joinToString(":")
                    val oui = octets.take(3).joinToString(":")
                    mac to oui
                }
                6 -> {
                    val octets = (0 until 6 step 2).map { cleaned.substring(it, it + 2) }
                    val oui = octets.joinToString(":")
                    "$oui:00:00:00" to oui
                }
                else -> null
            }
        }

        fun extractMacCandidates(text: String): List<String> {
            val matches = MAC_EXTRACT_RE.findAll(text).map { it.value }.distinct().toList()
            if (matches.isNotEmpty()) return matches
            val trimmed = text.trim()
            return if (trimmed.isNotEmpty()) listOf(trimmed) else emptyList()
        }

        fun inferDeviceHint(vendor: String): String? {
            val low = vendor.lowercase()
            for ((keywords, hint) in VENDOR_HINTS) {
                if (keywords.any { low.contains(it) }) return hint
            }
            return null
        }
    }

    fun builtinCount(): Int = builtinOui.size
    fun cachedCount(): Int = cacheStore.count()

    private fun checkSpecial(mac: String): Pair<String, String>? {
        SPECIAL_MACS[mac]?.let { return it }
        if (mac.startsWith("00:00:5E:00:01:")) {
            val vrid = mac.substringAfterLast(":").toIntOrNull(16) ?: 0
            return "VRRP Virtual Router (VRID $vrid)" to "Gateway redundante VRRP"
        }
        if (mac.startsWith("00:00:0C:07:AC:")) {
            val grp = mac.substringAfterLast(":").toIntOrNull(16) ?: 0
            return "Cisco HSRP v1 (Grupo $grp)" to "Gateway redundante Cisco HSRP"
        }
        if (mac.startsWith("01:00:5E:")) {
            return "IPv4 Multicast (RFC 1112)" to "Dirección MAC multicast IPv4"
        }
        if (mac.startsWith("33:33:")) {
            return "IPv6 Multicast / ND" to "Dirección MAC multicast IPv6"
        }
        return null
    }

    fun lookupOffline(rawMac: String): MacLookupResult {
        val norm = normalizeMac(rawMac)
            ?: return MacLookupResult(
                query = rawMac,
                mac = "",
                ouiPrefix = "",
                vendor = "MAC inválida",
                source = MacSource.UNKNOWN,
                isValid = false,
                notes = listOf("Formatos válidos: AA:BB:CC:DD:EE:FF, AA-BB-CC..., aaaa.bbbb.cccc o prefijo OUI de 6 hex.")
            )

        val (mac, oui) = norm
        val firstOctet = mac.substring(0, 2).toInt(16)
        val isMulticast = (firstOctet and 0x01) != 0
        val isLaa = (firstOctet and 0x02) != 0
        val notes = mutableListOf<String>()

        if (isMulticast) notes.add("Bit Multicast activo (trama de grupo o protocolo L2).")
        if (isLaa && !isMulticast) {
            notes.add("MAC administrada localmente (LAA): suele ser una MAC aleatoria de móvil/portátil o interfaz virtual.")
        }

        checkSpecial(mac)?.let { (vendor, hint) ->
            notes.add(hint)
            return MacLookupResult(
                query = rawMac,
                mac = mac,
                ouiPrefix = oui,
                vendor = vendor,
                source = MacSource.SPECIAL,
                isMulticast = isMulticast,
                isLocallyAdministered = isLaa,
                deviceHint = hint,
                notes = notes
            )
        }

        cacheStore.get(oui)?.let { cached ->
            return MacLookupResult(
                query = rawMac,
                mac = mac,
                ouiPrefix = oui,
                vendor = cached,
                source = MacSource.CACHE,
                isMulticast = isMulticast,
                isLocallyAdministered = isLaa,
                deviceHint = inferDeviceHint(cached),
                notes = notes
            )
        }

        builtinOui[oui]?.let { built ->
            return MacLookupResult(
                query = rawMac,
                mac = mac,
                ouiPrefix = oui,
                vendor = built,
                source = MacSource.BUILTIN,
                isMulticast = isMulticast,
                isLocallyAdministered = isLaa,
                deviceHint = inferDeviceHint(built),
                notes = notes
            )
        }

        return MacLookupResult(
            query = rawMac,
            mac = mac,
            ouiPrefix = oui,
            vendor = if (isLaa) "Desconocido (LAA / privada)" else "Desconocido",
            source = MacSource.UNKNOWN,
            isMulticast = isMulticast,
            isLocallyAdministered = isLaa,
            notes = notes
        )
    }

    suspend fun lookup(rawMac: String, allowOnline: Boolean = true): MacLookupResult {
        val offline = lookupOffline(rawMac)
        if (!offline.isValid || offline.source != MacSource.UNKNOWN) return offline
        if (offline.isLocallyAdministered || offline.isMulticast || !allowOnline) return offline

        val onlineVendor = withContext(Dispatchers.IO) {
            queryOnlineVendor(offline.mac, offline.ouiPrefix)
        }
        return if (!onlineVendor.isNullOrBlank()) {
            cacheStore.put(offline.ouiPrefix, onlineVendor)
            offline.copy(
                vendor = onlineVendor,
                source = MacSource.ONLINE,
                deviceHint = inferDeviceHint(onlineVendor)
            )
        } else {
            offline
        }
    }

    private fun queryOnlineVendor(mac: String, ouiPrefix: String): String? {
        // 1) api.maclookup.app
        try {
            val conn = (URL("https://api.maclookup.app/v2/macs/$ouiPrefix").openConnection() as HttpURLConnection).apply {
                connectTimeout = 4000
                readTimeout = 4000
                setRequestProperty("User-Agent", "The-Other-Side-Android/0.1")
            }
            if (conn.responseCode == 200) {
                val body = conn.inputStream.bufferedReader().use { it.readText() }
                val json = JSONObject(body)
                if (json.optBoolean("found", false)) {
                    val company = json.optString("company", "").trim()
                    if (company.isNotEmpty()) return company
                }
            }
        } catch (_: Exception) {
            // fallback
        }

        // 2) api.macvendors.com
        try {
            val conn = (URL("https://api.macvendors.com/$mac").openConnection() as HttpURLConnection).apply {
                connectTimeout = 4000
                readTimeout = 4000
                setRequestProperty("User-Agent", "The-Other-Side-Android/0.1")
            }
            if (conn.responseCode == 200) {
                val vendor = conn.inputStream.bufferedReader().use { it.readText() }.trim()
                if (vendor.isNotEmpty() && !vendor.lowercase().contains("not found")) {
                    return vendor
                }
            }
        } catch (_: Exception) {
            // sin internet o rate limit
        }
        return null
    }
}
