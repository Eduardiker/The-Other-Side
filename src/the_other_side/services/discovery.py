"""Descubrimiento pasivo LLDP/CDP (qué hay al otro lado del cable) y tabla/escaneo ARP."""

from __future__ import annotations

import asyncio
import datetime
import ipaddress
import json
import platform
import re
import shutil
import socket
import struct
import subprocess

from the_other_side.models import ArpEntry, ArpScanResponse, LinkNeighbor, NeighborDiscoveryResponse
from the_other_side.services.interfaces import get_default_gateways, list_interfaces
from the_other_side.services.mac_oui import mac_oui_service, normalize_mac

LLDP_ETHERTYPE = 0x88CC
CDP_DST_MAC = "01:00:0C:CC:CC:CC"

LLDP_CAPABILITIES = {
    0: "Other",
    1: "Repeater",
    2: "Switch (Bridge)",
    3: "WLAN Access Point",
    4: "Router",
    5: "Telephone (VoIP)",
    6: "DOCSIS Cable Device",
    7: "Station Only",
    8: "C-VLAN Component",
    9: "S-VLAN Component",
    10: "Two-port MAC Relay",
}

CDP_CAPABILITIES = {
    0x01: "Router",
    0x02: "Transparent Bridge",
    0x04: "Source Route Bridge",
    0x08: "Switch",
    0x10: "Host",
    0x20: "IGMP",
    0x40: "Repeater",
    0x80: "Phone (VoIP)",
}


def _now_iso() -> str:
    return datetime.datetime.now(datetime.timezone.utc).isoformat()


def _format_mac_bytes(raw: bytes) -> str:
    return ":".join(f"{b:02X}" for b in raw)


def _decode_text(raw: bytes) -> str:
    return raw.decode("utf-8", errors="replace").strip("\x00 \r\n")


def parse_lldp_payload(payload: bytes, source_mac: str, interface: str) -> LinkNeighbor | None:
    """Decodifica una PDU LLDP (IEEE 802.1AB) a partir de los bytes de carga útil."""
    offset = 0
    length = len(payload)
    chassis_id: str | None = None
    port_id: str | None = None
    port_desc: str | None = None
    sys_name: str | None = None
    sys_desc: str | None = None
    ttl: int | None = None
    mgmt_ips: list[str] = []
    capabilities: list[str] = []
    vlan_id: int | None = None
    vlan_name: str | None = None
    voice_vlan_id: int | None = None
    poe_info: str | None = None

    while offset + 2 <= length:
        header = struct.unpack("!H", payload[offset : offset + 2])[0]
        tlv_type = (header >> 9) & 0x7F
        tlv_len = header & 0x1FF
        offset += 2

        if tlv_type == 0:  # End of LLDPDU
            break
        if offset + tlv_len > length:
            break

        val = payload[offset : offset + tlv_len]
        offset += tlv_len

        if tlv_type == 1 and len(val) >= 2:  # Chassis ID
            subtype = val[0]
            data = val[1:]
            if subtype == 4 and len(data) == 6:
                chassis_id = _format_mac_bytes(data)
            elif subtype == 5 and len(data) >= 5 and data[0] == 1:
                chassis_id = socket.inet_ntoa(data[1:5])
            else:
                chassis_id = _decode_text(data)

        elif tlv_type == 2 and len(val) >= 2:  # Port ID
            subtype = val[0]
            data = val[1:]
            if subtype == 3 and len(data) == 6:
                port_id = _format_mac_bytes(data)
            else:
                port_id = _decode_text(data)

        elif tlv_type == 3 and len(val) >= 2:  # TTL
            ttl = struct.unpack("!H", val[:2])[0]

        elif tlv_type == 4:  # Port Description
            port_desc = _decode_text(val)

        elif tlv_type == 5:  # System Name
            sys_name = _decode_text(val)

        elif tlv_type == 6:  # System Description
            sys_desc = _decode_text(val)

        elif tlv_type == 7 and len(val) >= 4:  # System Capabilities
            enabled_mask = struct.unpack("!H", val[2:4])[0]
            for bit, label in LLDP_CAPABILITIES.items():
                if enabled_mask & (1 << bit):
                    capabilities.append(label)

        elif tlv_type == 8 and len(val) >= 2:  # Management Address
            addr_len = val[0]
            if addr_len >= 2 and 1 + addr_len <= len(val):
                addr_subtype = val[1]
                addr_bytes = val[2 : 1 + addr_len]
                if addr_subtype == 1 and len(addr_bytes) == 4:
                    ip_str = socket.inet_ntoa(addr_bytes)
                    if ip_str not in mgmt_ips:
                        mgmt_ips.append(ip_str)
                elif addr_subtype == 2 and len(addr_bytes) == 16:
                    ip_str = socket.inet_ntop(socket.AF_INET6, addr_bytes)
                    if ip_str not in mgmt_ips:
                        mgmt_ips.append(ip_str)

        elif tlv_type == 127 and len(val) >= 4:  # Org-Specific TLV
            oui = val[0:3]
            subtype = val[3]
            org_data = val[4:]

            # IEEE 802.1 (00-80-C2)
            if oui == b"\x00\x80\xc2":
                if subtype == 1 and len(org_data) >= 2:  # Port VLAN ID
                    vlan_id = struct.unpack("!H", org_data[:2])[0]
                elif subtype == 3 and len(org_data) >= 3:  # VLAN Name
                    vid = struct.unpack("!H", org_data[:2])[0]
                    name_len = org_data[2]
                    vname = _decode_text(org_data[3 : 3 + name_len])
                    if vlan_id is None:
                        vlan_id = vid
                    if vname:
                        vlan_name = vname

            # IEEE 802.3 (00-12-0F)
            elif oui == b"\x00\x12\x0f":
                if subtype == 2 and len(org_data) >= 3:  # Power via MDI (PoE)
                    pse_support = bool(org_data[0] & 0x02)
                    pse_enabled = bool(org_data[0] & 0x04)
                    power_class = org_data[2]
                    if pse_enabled:
                        poe_info = f"PoE PSE activo (clase {power_class})"
                    elif pse_support:
                        poe_info = f"PoE PSE soportado (clase {power_class})"

            # TIA LLDP-MED (00-12-BB)
            elif oui == b"\x00\x12\xbb":
                if subtype == 2 and len(org_data) >= 4:  # Network Policy (Voice VLAN)
                    app_type = org_data[0]
                    flags_vlan = struct.unpack("!H", org_data[1:3])[0]
                    vid = (flags_vlan >> 1) & 0x0FFF
                    if app_type == 1 and vid > 0:
                        voice_vlan_id = vid

    if not any([chassis_id, port_id, sys_name, sys_desc]):
        return None

    norm_src, _ = normalize_mac(source_mac)
    vendor = mac_oui_service.lookup_sync_offline(norm_src or source_mac).vendor

    return LinkNeighbor(
        protocol="LLDP",
        interface=interface,
        source_mac=norm_src or source_mac,
        source_vendor=vendor,
        chassis_id=chassis_id,
        system_name=sys_name,
        system_description=sys_desc,
        port_id=port_id,
        port_description=port_desc,
        management_ips=mgmt_ips,
        vlan_id=vlan_id,
        vlan_name=vlan_name,
        voice_vlan_id=voice_vlan_id,
        capabilities=capabilities,
        poe_info=poe_info,
        ttl=ttl,
        captured_at=_now_iso(),
    )


def parse_cdp_payload(payload: bytes, source_mac: str, interface: str) -> LinkNeighbor | None:
    """Decodifica una trama CDP (Cisco Discovery Protocol) empezando en el campo Version."""
    if len(payload) < 4:
        return None

    # Version (1B), TTL (1B), Checksum (2B)
    ttl = payload[1]
    offset = 4
    length = len(payload)

    device_id: str | None = None
    port_id: str | None = None
    platform_str: str | None = None
    software_ver: str | None = None
    mgmt_ips: list[str] = []
    capabilities: list[str] = []
    vlan_id: int | None = None
    voice_vlan_id: int | None = None
    duplex: str | None = None
    poe_info: str | None = None

    while offset + 4 <= length:
        tlv_type, tlv_len = struct.unpack("!HH", payload[offset : offset + 4])
        if tlv_len < 4 or offset + tlv_len > length:
            break
        val = payload[offset + 4 : offset + tlv_len]
        offset += tlv_len

        if tlv_type == 0x0001:  # Device ID
            device_id = _decode_text(val)
        elif tlv_type == 0x0002 and len(val) >= 4:  # Addresses
            num_addrs = struct.unpack("!I", val[:4])[0]
            pos = 4
            for _ in range(num_addrs):
                if pos + 2 > len(val):
                    break
                proto_type = val[pos]
                proto_len = val[pos + 1]
                pos += 2 + proto_len
                if pos + 2 > len(val):
                    break
                addr_len = struct.unpack("!H", val[pos : pos + 2])[0]
                pos += 2
                if pos + addr_len > len(val):
                    break
                addr_bytes = val[pos : pos + addr_len]
                pos += addr_len
                if proto_type == 1 and addr_len == 4:
                    ip_str = socket.inet_ntoa(addr_bytes)
                    if ip_str not in mgmt_ips:
                        mgmt_ips.append(ip_str)
        elif tlv_type == 0x0003:  # Port ID
            port_id = _decode_text(val)
        elif tlv_type == 0x0004 and len(val) >= 4:  # Capabilities
            cap_mask = struct.unpack("!I", val[:4])[0]
            for bit, label in CDP_CAPABILITIES.items():
                if cap_mask & bit:
                    capabilities.append(label)
        elif tlv_type == 0x0005:  # Software Version
            software_ver = _decode_text(val)
        elif tlv_type == 0x0006:  # Platform
            platform_str = _decode_text(val)
        elif tlv_type == 0x000A and len(val) >= 2:  # Native VLAN
            vlan_id = struct.unpack("!H", val[:2])[0]
        elif tlv_type == 0x000B and len(val) >= 1:  # Duplex
            duplex = "Full" if val[0] == 1 else "Half"
        elif tlv_type == 0x000E and len(val) >= 3:  # VoIP VLAN Reply
            voice_vlan_id = struct.unpack("!H", val[1:3])[0]
        elif tlv_type == 0x0010 and len(val) >= 4:  # Power Consumption (mW)
            mw = struct.unpack("!I", val[:4])[0]
            poe_info = f"PoE {mw / 1000:.1f} W"

    if not any([device_id, port_id, platform_str]):
        return None

    norm_src, _ = normalize_mac(source_mac)
    vendor = mac_oui_service.lookup_sync_offline(norm_src or source_mac).vendor

    return LinkNeighbor(
        protocol="CDP",
        interface=interface,
        source_mac=norm_src or source_mac,
        source_vendor=vendor,
        chassis_id=norm_src or source_mac,
        system_name=device_id,
        system_description=software_ver,
        platform=platform_str,
        port_id=port_id,
        management_ips=mgmt_ips,
        vlan_id=vlan_id,
        voice_vlan_id=voice_vlan_id,
        capabilities=capabilities,
        duplex=duplex,
        poe_info=poe_info,
        ttl=ttl,
        captured_at=_now_iso(),
    )


def parse_raw_ethernet_frame(frame: bytes, interface: str) -> LinkNeighbor | None:
    """Identifica y decodifica una trama Ethernet II / 802.3 LLDP o CDP."""
    if len(frame) < 14:
        return None
    dst_mac = _format_mac_bytes(frame[0:6])
    src_mac = _format_mac_bytes(frame[6:12])
    ethertype = struct.unpack("!H", frame[12:14])[0]
    offset = 14

    # Soporta etiqueta 802.1Q VLAN en la trama
    if ethertype == 0x8100 and len(frame) >= 18:
        ethertype = struct.unpack("!H", frame[16:18])[0]
        offset = 18

    if ethertype == LLDP_ETHERTYPE:
        return parse_lldp_payload(frame[offset:], src_mac, interface)

    # CDP usa Ethernet 802.3 + LLC (AA AA 03) + SNAP OUI (00 00 0C) + PID (20 00)
    if dst_mac == CDP_DST_MAC and len(frame) >= offset + 8:
        llc_snap = frame[offset : offset + 8]
        if llc_snap == b"\xaa\xaa\x03\x00\x00\x0c\x20\x00":
            return parse_cdp_payload(frame[offset + 8 :], src_mac, interface)

    return None


def _read_lldpctl_neighbors(interface: str) -> list[LinkNeighbor]:
    """Si el demonio lldpd (`lldpctl`) está instalado en Linux, lee sus vecinos al instante."""
    if platform.system().lower() != "linux" or not shutil.which("lldpctl"):
        return []
    try:
        out = subprocess.check_output(
            ["lldpctl", "-f", "json", interface],
            text=True,
            stderr=subprocess.DEVNULL,
            timeout=3,
        )
        data = json.loads(out)
    except Exception:
        return []

    results: list[LinkNeighbor] = []
    lldp_node = data.get("lldp", {})
    ifaces = lldp_node.get("interface", [])
    if isinstance(ifaces, dict):
        ifaces = [ifaces]

    for entry in ifaces:
        for iface_name, details in entry.items():
            chassis_block = details.get("chassis", {})
            port_block = details.get("port", {})
            vlan_block = details.get("vlan", {})

            sys_name = None
            chassis_id = None
            sys_desc = None
            mgmt_ips: list[str] = []
            caps: list[str] = []

            for ch_name, ch_info in chassis_block.items():
                sys_name = ch_name
                if isinstance(ch_info, dict):
                    id_obj = ch_info.get("id", {})
                    if isinstance(id_obj, dict):
                        chassis_id = id_obj.get("value")
                    sys_desc = ch_info.get("descr")
                    m_ip = ch_info.get("mgmt-ip")
                    if isinstance(m_ip, str):
                        mgmt_ips.append(m_ip)
                    elif isinstance(m_ip, list):
                        mgmt_ips.extend(str(x) for x in m_ip)

            port_id = None
            port_desc = None
            if isinstance(port_block, dict):
                p_id_obj = port_block.get("id", {})
                port_id = p_id_obj.get("value") if isinstance(p_id_obj, dict) else str(p_id_obj or "")
                port_desc = port_block.get("descr")

            vlan_id = None
            vlan_name = None
            if isinstance(vlan_block, dict):
                try:
                    vlan_id = int(vlan_block.get("vlan-id"))
                except Exception:
                    pass
                vlan_name = vlan_block.get("value")

            mac_candidate = chassis_id or "00:00:00:00:00:00"
            norm_mac, _ = normalize_mac(mac_candidate)
            vendor = mac_oui_service.lookup_sync_offline(norm_mac).vendor if norm_mac else None

            results.append(
                LinkNeighbor(
                    protocol="LLDP",
                    interface=iface_name,
                    source_mac=norm_mac or mac_candidate,
                    source_vendor=vendor,
                    chassis_id=chassis_id,
                    system_name=sys_name,
                    system_description=sys_desc,
                    port_id=port_id,
                    port_description=port_desc,
                    management_ips=mgmt_ips,
                    vlan_id=vlan_id,
                    vlan_name=vlan_name,
                    capabilities=caps,
                    captured_at=_now_iso(),
                )
            )
    return results


async def listen_lldp_cdp(interface: str, duration_sec: float = 15.0) -> NeighborDiscoveryResponse:
    """Escucha pasivamente tramas LLDP y CDP en la interfaz seleccionada."""
    duration_sec = max(2.0, min(duration_sec, 65.0))
    warnings: list[str] = []
    found: dict[tuple[str, str, str | None], LinkNeighbor] = {}

    # 1) Intento instantáneo con lldpctl si existe en Linux
    for nb in _read_lldpctl_neighbors(interface):
        found[(nb.protocol, nb.source_mac, nb.port_id)] = nb

    # 2) Captura pasiva en vivo con Scapy (en un hilo aparte para no bloquear FastAPI)
    capture_method = "scapy"

    def _sniff_blocking() -> list[LinkNeighbor]:
        from scapy.all import sniff  # type: ignore[import-untyped]

        captured: list[LinkNeighbor] = []

        def _handle(pkt: object) -> None:
            raw_bytes = bytes(pkt)  # type: ignore[arg-type]
            neighbor = parse_raw_ethernet_frame(raw_bytes, interface)
            if neighbor:
                captured.append(neighbor)

        sniff(
            iface=interface,
            filter="ether proto 0x88cc or ether dst 01:00:0c:cc:cc:cc",
            prn=_handle,
            store=False,
            timeout=duration_sec,
        )
        return captured

    try:
        sniffed = await asyncio.to_thread(_sniff_blocking)
        for nb in sniffed:
            # Enriquecer fabricante online si no estaba en caché
            if nb.source_mac:
                res = await mac_oui_service.lookup(nb.source_mac, allow_online=True)
                nb.source_vendor = res.vendor
            found[(nb.protocol, nb.source_mac, nb.port_id)] = nb
    except PermissionError:
        capture_method = "lldpctl_only" if found else "unavailable"
        warnings.append(
            "Se requieren permisos de administrador (Linux: `sudo ./run.sh` / Windows: Administrador + Npcap) "
            "para capturar tramas LLDP y CDP en crudo."
        )
    except Exception as exc:
        capture_method = "lldpctl_only" if found else "unavailable"
        msg = str(exc)
        if "winpcap" in msg.lower() or "npcap" in msg.lower():
            warnings.append("Npcap no está instalado en Windows. Instálalo desde npcap.com para capturar LLDP/CDP.")
        elif "operation not permitted" in msg.lower() or "permission" in msg.lower():
            warnings.append("Permisos insuficientes para abrir socket raw L2. Ejecuta con privilegios elevados.")
        else:
            warnings.append(f"No se pudo capturar en '{interface}': {msg}")

    if not found and not warnings:
        warnings.append(
            f"No se recibieron anuncios LLDP ni CDP en {duration_sec:.0f}s. "
            "Los switches suelen anunciar cada 30s (LLDP) o 60s (CDP); prueba a subir el tiempo de escucha a 35-65s."
        )

    return NeighborDiscoveryResponse(
        interface=interface,
        duration_sec=duration_sec,
        neighbors=list(found.values()),
        capture_method=capture_method,
        warnings=warnings,
    )


def _read_os_arp_table(interface: str | None = None) -> list[dict[str, str | None]]:
    """Lee la tabla ARP / Neighbor del sistema operativo (Linux `ip neigh`, Windows `arp -a`)."""
    entries: list[dict[str, str | None]] = []
    system = platform.system().lower()

    try:
        if system == "linux" and shutil.which("ip"):
            cmd = ["ip", "-4", "neigh", "show"]
            if interface:
                cmd.extend(["dev", interface])
            out = subprocess.check_output(cmd, text=True, stderr=subprocess.DEVNULL, timeout=4)
            for line in out.splitlines():
                parts = line.split()
                if not parts:
                    continue
                ip = parts[0]
                dev = None
                lladdr = None
                state = parts[-1] if parts else None
                if "dev" in parts:
                    idx = parts.index("dev")
                    if idx + 1 < len(parts):
                        dev = parts[idx + 1]
                if "lladdr" in parts:
                    idx = parts.index("lladdr")
                    if idx + 1 < len(parts):
                        lladdr = parts[idx + 1]
                if lladdr:
                    entries.append({"ip": ip, "mac": lladdr, "interface": dev, "state": state})
        else:
            out = subprocess.check_output(["arp", "-a"], text=True, stderr=subprocess.DEVNULL, timeout=4)
            # Soporta salida de Windows y BSD/Linux arp -a
            for line in out.splitlines():
                m_win = re.search(
                    r"(\d{1,3}(?:\.\d{1,3}){3})\s+([0-9a-fA-F]{2}[-:][0-9a-fA-F]{2}(?:[-:][0-9a-fA-F]{2}){4})\s+(\S+)",
                    line,
                )
                if m_win:
                    entries.append(
                        {"ip": m_win.group(1), "mac": m_win.group(2), "interface": interface, "state": m_win.group(3)}
                    )
                    continue
                m_unix = re.search(
                    r"\((\d{1,3}(?:\.\d{1,3}){3})\)\s+at\s+([0-9a-fA-F:]{11,17})(?:.*on\s+(\S+))?",
                    line,
                )
                if m_unix:
                    dev = m_unix.group(3)
                    if interface and dev and dev != interface:
                        continue
                    entries.append({"ip": m_unix.group(1), "mac": m_unix.group(2), "interface": dev, "state": "REACHABLE"})
    except Exception:
        pass

    return entries


async def _active_subnet_poke(subnet: str) -> None:
    """Despierta entradas ARP locales enviando probes ligeros UDP/TCP en paralelo sin requerir root."""
    try:
        net = ipaddress.ip_network(subnet, strict=False)
    except ValueError:
        return

    # Limitamos a redes /24 (máximo 254 hosts) para evitar tormentas
    hosts = list(net.hosts())[:254]
    sem = asyncio.Semaphore(64)

    async def _touch(ip: str) -> None:
        async with sem:
            try:
                # Abrir un socket UDP y enviar 1 byte a puerto alto fuerza al kernel a resolver ARP
                loop = asyncio.get_running_loop()
                sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                sock.setblocking(False)
                try:
                    await loop.sock_sendto(sock, b"\x00", (ip, 9))
                finally:
                    sock.close()
            except Exception:
                pass

    await asyncio.gather(*[_touch(str(h)) for h in hosts])
    await asyncio.sleep(0.35)


async def scan_arp_neighbors(
    interface: str | None = None,
    active_scan: bool = False,
    allow_online_oui: bool = True,
) -> ArpScanResponse:
    """Lista los equipos descubiertos por ARP en el segmento local con su fabricante de MAC."""
    warnings: list[str] = []
    method = "os_table"
    subnet_str: str | None = None

    nics = {n.name: n for n in list_interfaces()}
    selected_nic = nics.get(interface) if interface else None
    if selected_nic and selected_nic.ipv4 and selected_nic.netmask:
        try:
            iface_obj = ipaddress.ip_interface(f"{selected_nic.ipv4[0]}/{selected_nic.netmask}")
            net = iface_obj.network
            if net.prefixlen < 24:
                # Escaneamos solo el /24 local donde está el técnico
                net = ipaddress.ip_network(f"{selected_nic.ipv4[0]}/24", strict=False)
                warnings.append(f"La máscara de red es /{iface_obj.network.prefixlen}; el barrido activo se acota a {net}.")
            subnet_str = str(net)
        except ValueError:
            subnet_str = None

    raw_rows: list[dict[str, str | None]] = []

    if active_scan and subnet_str:
        # Intento 1: Scapy ARP request (L2 directo, rapidísimo y exacto si hay permisos)
        scapy_ok = False
        try:
            def _scapy_arp() -> list[dict[str, str | None]]:
                from scapy.all import ARP, Ether, srp  # type: ignore[import-untyped]

                ans, _ = srp(
                    Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(pdst=subnet_str),
                    iface=interface,
                    timeout=2.0,
                    verbose=False,
                )
                return [
                    {"ip": rcv.psrc, "mac": rcv.hwsrc, "interface": interface, "state": "REACHABLE"}
                    for _, rcv in ans
                ]

            raw_rows = await asyncio.to_thread(_scapy_arp)
            scapy_ok = True
            method = "scapy_arp"
        except Exception:
            scapy_ok = False

        # Intento 2: Fallback sin root (forzar ARP del kernel + leer tabla ARP del SO)
        if not scapy_ok:
            await _active_subnet_poke(subnet_str)
            method = "kernel_poke_arp"
            warnings.append("Escaneo activo realizado en modo sin privilegios (consulta ARP del kernel).")

    os_rows = _read_os_arp_table(interface)
    merged: dict[str, dict[str, str | None]] = {}
    for row in os_rows + raw_rows:
        ip = row.get("ip")
        mac = row.get("mac")
        if not ip or not mac:
            continue
        norm_mac, _ = normalize_mac(mac)
        if not norm_mac or norm_mac in ("00:00:00:00:00:00", "FF:FF:FF:FF:FF:FF"):
            continue
        merged[ip] = {
            "ip": ip,
            "mac": norm_mac,
            "interface": row.get("interface") or interface,
            "state": row.get("state"),
        }

    gateways = set(get_default_gateways().values())
    sorted_rows = sorted(merged.values(), key=lambda r: ipaddress.ip_address(r["ip"] or "0.0.0.0"))
    mac_results = await mac_oui_service.lookup_many(
        [str(r["mac"]) for r in sorted_rows],
        allow_online=allow_online_oui,
    )

    entries: list[ArpEntry] = []
    for row, mac_info in zip(sorted_rows, mac_results):
        entries.append(
            ArpEntry(
                ip=str(row["ip"]),
                mac=str(row["mac"]),
                vendor=mac_info.vendor,
                vendor_source=mac_info.source,
                interface=row.get("interface"),
                state=row.get("state"),
                is_gateway=str(row["ip"]) in gateways,
                is_locally_administered=mac_info.is_locally_administered,
            )
        )

    return ArpScanResponse(
        interface=interface,
        subnet=subnet_str,
        method=method,
        entries=entries,
        warnings=warnings,
    )
