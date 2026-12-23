"""Diagnóstico de interfaces de red (NIC) y test físico de cable (TDR / ethtool / PowerShell)."""

from __future__ import annotations

import asyncio
import json
import os
import platform
import re
import shutil
import socket
import subprocess

import psutil

from the_other_side.models import CableDiagnosticResult, CablePairResult, NicInfo
from the_other_side.services.mac_oui import mac_oui_service, normalize_mac

VIRTUAL_NAME_HINTS = (
    "lo",
    "loopback",
    "docker",
    "br-",
    "veth",
    "virbr",
    "tun",
    "tap",
    "wg",
    "tailscale",
    "zt",
    "vmnet",
    "vboxnet",
    "vethernet",
    "wsl",
    "hyper-v",
)

WIRELESS_NAME_HINTS = (
    "wi-fi",
    "wifi",
    "wlan",
    "wireless",
    "inalámbric",
    "inalambric",
    "802.11",
    "airport",
)

_WIN_WLAN_CACHE: tuple[float, set[str]] = (0.0, set())


def _get_windows_wlan_names() -> set[str]:
    """Obtiene los nombres reales de adaptadores WLAN en Windows mediante `netsh wlan show interfaces` (cacheado 15s)."""
    global _WIN_WLAN_CACHE
    import time

    now = time.monotonic()
    if now - _WIN_WLAN_CACHE[0] < 15.0:
        return _WIN_WLAN_CACHE[1]

    names: set[str] = set()
    if platform.system().lower() == "windows":
        try:
            raw = subprocess.check_output(
                ["netsh", "wlan", "show", "interfaces"],
                stderr=subprocess.DEVNULL,
                timeout=2,
            )
            text = raw.decode("utf-8", errors="ignore")
            for line in text.splitlines():
                if ":" not in line:
                    continue
                k, v = [p.strip() for p in line.split(":", 1)]
                if k.lower() in ("name", "nombre") and v:
                    names.add(v.lower())
        except Exception:
            pass
    _WIN_WLAN_CACHE = (now, names)
    return names


def detect_is_wireless(name: str, windows_wlan_names: set[str] | None = None) -> bool:
    """Determina si una interfaz de red es inalámbrica (Wi-Fi) en Linux, Windows o macOS."""
    low = (name or "").strip().lower()
    if not low:
        return False

    # 1. Linux kernel sysfs (fuente exacta)
    if platform.system().lower() == "linux":
        if os.path.isdir(f"/sys/class/net/{name}/wireless") or os.path.exists(f"/sys/class/net/{name}/phy80211"):
            return True
        if re.match(r"^(wl|wlan|wlp|wlo|wlx)\d*", low):
            return True

    # 2. Windows netsh wlan (soporta interfaces renombradas)
    if windows_wlan_names and low in windows_wlan_names:
        return True

    # 3. Heurísticas de nombre multiplataforma (ES/EN)
    return any(hint in low for hint in WIRELESS_NAME_HINTS) or bool(re.match(r"^(wlan|wlp|wlo|wlx)\d*", low))

DUPLEX_MAP = {
    psutil.NIC_DUPLEX_FULL: "full",
    psutil.NIC_DUPLEX_HALF: "half",
    psutil.NIC_DUPLEX_UNKNOWN: "unknown",
}

PAIR_PIN_MAP = {
    "A": ("Par A (Tx/Bi_DA)", "1-2"),
    "B": ("Par B (Rx/Bi_DB)", "3-6"),
    "C": ("Par C (Bi_DC)", "4-5"),
    "D": ("Par D (Bi_DD)", "7-8"),
}

TDR_STATUS_TRANSLATIONS = {
    "ok": ("ok", "OK (continuidad correcta)"),
    "open": ("open", "Cortado / Circuito abierto (Open)"),
    "same-short": ("short_same_pair", "Cortocircuito en el mismo par"),
    "short": ("short_same_pair", "Cortocircuito"),
    "cross-short": ("short_cross_pair", "Cortocircuito entre pares (Cross-short)"),
    "abnormal": ("abnormal", "Impedancia anómala / conector defectuoso"),
    "unknown": ("unknown", "Sin datos / no determinado"),
}


def is_admin_user() -> bool:
    """Detecta si el proceso se ejecuta con privilegios de administrador / root."""
    if os.name == "nt":
        try:
            import ctypes

            return bool(ctypes.windll.shell32.IsUserAnAdmin())
        except Exception:
            return False
    return hasattr(os, "geteuid") and os.geteuid() == 0


def get_default_gateways() -> dict[str, str]:
    """Obtiene el gateway por defecto por interfaz en Linux y Windows."""
    gateways: dict[str, str] = {}
    system = platform.system().lower()
    try:
        if system == "linux" and shutil.which("ip"):
            out = subprocess.check_output(
                ["ip", "route", "show", "default"],
                text=True,
                stderr=subprocess.DEVNULL,
                timeout=3,
            )
            for line in out.splitlines():
                m = re.search(r"default\s+via\s+(\S+)\s+dev\s+(\S+)", line)
                if m:
                    gateways[m.group(2)] = m.group(1)
        elif system == "windows":
            out = subprocess.check_output(
                ["route", "PRINT", "0.0.0.0"],
                text=True,
                stderr=subprocess.DEVNULL,
                timeout=3,
            )
            for line in out.splitlines():
                parts = line.split()
                if len(parts) >= 4 and parts[0] == "0.0.0.0" and parts[1] == "0.0.0.0":
                    gw, iface_ip = parts[2], parts[3]
                    gateways[iface_ip] = gw
                    gateways.setdefault("_default", gw)
    except Exception:
        pass
    return gateways


def list_interfaces() -> list[NicInfo]:
    """Lista todas las tarjetas de red con estado físico, velocidad, dúplex y contadores de error."""
    addrs = psutil.net_if_addrs()
    try:
        stats = psutil.net_if_stats()
    except Exception:
        stats = {}
    try:
        io_counters = psutil.net_io_counters(pernic=True)
    except Exception:
        io_counters = {}
    gateways = get_default_gateways()
    win_wlan_names = _get_windows_wlan_names()
    af_packet = getattr(psutil, "AF_LINK", None)

    result: list[NicInfo] = []
    for name, addr_list in addrs.items():
        st = stats.get(name)
        io = io_counters.get(name)

        ipv4_list: list[str] = []
        ipv6_list: list[str] = []
        netmask: str | None = None
        mac: str | None = None

        for a in addr_list:
            if a.family == socket.AF_INET:
                ipv4_list.append(a.address)
                if not netmask and a.netmask:
                    netmask = a.netmask
            elif a.family == socket.AF_INET6:
                ipv6_list.append(a.address.split("%")[0])
            elif af_packet is not None and a.family == af_packet:
                norm_mac, _ = normalize_mac(a.address)
                if norm_mac and norm_mac != "00:00:00:00:00:00":
                    mac = norm_mac

        vendor: str | None = None
        if mac:
            lookup = mac_oui_service.lookup_sync_offline(mac)
            vendor = lookup.vendor if lookup.source != "unknown" else None

        is_up = bool(st.isup) if st else False
        speed_mbps = int(st.speed) if st else 0
        duplex = DUPLEX_MAP.get(st.duplex, "unknown") if st else "unknown"
        mtu = int(st.mtu) if st else 0

        rx_errors = int(io.errin) if io else 0
        tx_errors = int(io.errout) if io else 0
        rx_drops = int(io.dropin) if io else 0
        tx_drops = int(io.dropout) if io else 0

        low_name = name.lower()
        is_loopback = low_name == "lo" or "loopback" in low_name or ("127.0.0.1" in ipv4_list)
        is_virtual = is_loopback or any(low_name.startswith(p) or p in low_name for p in VIRTUAL_NAME_HINTS)
        is_wireless = (not is_virtual) and detect_is_wireless(name, win_wlan_names)

        gw = gateways.get(name)
        if not gw and ipv4_list:
            gw = gateways.get(ipv4_list[0])

        hints: list[str] = []
        health: str = "ok"
        if not is_up:
            health = "down"
            if not is_virtual:
                hints.append(
                    "Wi-Fi desconectado o sin asociación a punto de acceso."
                    if is_wireless
                    else "Sin enlace físico (Link Down): cable desconectado, cortado o puerto apagado en el switch."
                )
        else:
            if not is_wireless and duplex == "half":
                health = "warning"
                hints.append("Enlace en Half-Duplex: posible error de autonegociación o degradación en el cableado.")
            if rx_errors > 0 or tx_errors > 0:
                health = "warning" if (rx_errors + tx_errors) < 50 else "critical"
                hints.append(
                    f"Se registran {rx_errors} errores RX y {tx_errors} errores TX (posible fallo de crimpado, interferencia o par dañado)."
                )
            if not is_virtual and not is_wireless and speed_mbps == 100:
                if health == "ok":
                    health = "warning"
                hints.append(
                    "Negociado a 100 Mbps: si el switch y la NIC son Gigabit, suele indicar que el par 4-5 o 7-8 está abierto/cortado."
                )
            if not is_virtual and not is_wireless and speed_mbps == 10:
                health = "critical"
                hints.append("Negociado a 10 Mbps: degradación severa del cableado o puerto forzado.")
            if not ipv4_list and not is_virtual:
                hints.append("Enlace físico activo pero sin dirección IPv4 (¿VLAN sin DHCP o puerto 802.1X bloqueado?).")

        result.append(
            NicInfo(
                name=name,
                is_up=is_up,
                speed_mbps=speed_mbps,
                duplex=duplex,  # type: ignore[arg-type]
                mtu=mtu,
                mac=mac,
                vendor=vendor,
                ipv4=ipv4_list,
                ipv6=ipv6_list,
                netmask=netmask,
                gateway=gw,
                rx_bytes=int(io.bytes_recv) if io else 0,
                tx_bytes=int(io.bytes_sent) if io else 0,
                rx_packets=int(io.packets_recv) if io else 0,
                tx_packets=int(io.packets_sent) if io else 0,
                rx_errors=rx_errors,
                tx_errors=tx_errors,
                rx_drops=rx_drops,
                tx_drops=tx_drops,
                is_loopback=is_loopback,
                is_virtual_guess=is_virtual,
                is_wireless=is_wireless,
                health=health,  # type: ignore[arg-type]
                hints=hints,
            )
        )

    # Priorizamos interfaces físicas activas primero
    result.sort(key=lambda n: (n.is_loopback, n.is_virtual_guess, not n.is_up, n.name))
    return result


def parse_ethtool_cable_test(output: str) -> list[CablePairResult]:
    """Parsea la salida de `ethtool --cable-test <iface>` en resultados estructurados por par."""
    pair_status: dict[str, str] = {}
    pair_length: dict[str, float] = {}

    for line in output.splitlines():
        m_res = re.search(r"Pair\s+([A-D]),\s+fault\s+length:\s*([0-9]+(?:\.[0-9]+)?)m", line, re.IGNORECASE)
        if m_res:
            pair_length[m_res.group(1).upper()] = float(m_res.group(2))
            continue

        m_code = re.search(r"Pair\s+([A-D])\s+code\s+([A-Za-z0-9_\- ]+)", line, re.IGNORECASE)
        if m_code:
            letter = m_code.group(1).upper()
            raw_code = m_code.group(2).strip().lower()
            if "ok" in raw_code:
                pair_status[letter] = "ok"
            elif "open" in raw_code:
                pair_status[letter] = "open"
            elif "cross" in raw_code:
                pair_status[letter] = "cross-short"
            elif "short" in raw_code:
                pair_status[letter] = "same-short"
            elif "abnormal" in raw_code:
                pair_status[letter] = "abnormal"
            else:
                pair_status[letter] = "unknown"

    if not pair_status and not pair_length:
        return []

    pairs: list[CablePairResult] = []
    for letter in ("A", "B", "C", "D"):
        label, pins = PAIR_PIN_MAP[letter]
        raw_st = pair_status.get(letter, "unknown")
        norm_st, text_st = TDR_STATUS_TRANSLATIONS.get(raw_st, ("unknown", "Desconocido"))
        pairs.append(
            CablePairResult(
                pair=label,
                pins=pins,
                status=norm_st,  # type: ignore[arg-type]
                status_label=text_st,
                fault_length_m=pair_length.get(letter),
            )
        )
    return pairs


def parse_ethtool_link_info(output: str) -> dict[str, str | int | bool | None]:
    """Extrae velocidad máxima soportada, autonegociación y detección de enlace de `ethtool <iface>`."""
    info: dict[str, str | int | bool | None] = {
        "auto_neg": None,
        "link_detected": None,
        "supported_max_speed": None,
    }
    speeds: list[int] = []
    in_supported = False
    for line in output.splitlines():
        stripped = line.strip()
        if stripped.startswith("Supported link modes:"):
            in_supported = True
        elif ":" in stripped and not stripped.startswith(("10", "100", "1000", "2500", "5000", "10000", "25000", "40000")):
            in_supported = False

        if in_supported:
            for m in re.finditer(r"(\d+)base", stripped):
                speeds.append(int(m.group(1)))

        if stripped.startswith("Auto-negotiation:"):
            info["auto_neg"] = stripped.split(":", 1)[1].strip()
        elif stripped.startswith("Link detected:"):
            val = stripped.split(":", 1)[1].strip().lower()
            info["link_detected"] = val == "yes"

    if speeds:
        info["supported_max_speed"] = max(speeds)
    return info


def _build_heuristic_pairs(
    link_detected: bool,
    speed_mbps: int,
    supported_max_speed: int | None,
) -> list[CablePairResult]:
    """Genera el estado inferido de los 4 pares RJ-45 cuando no hay TDR por hardware."""
    pairs: list[CablePairResult] = []
    for letter in ("A", "B", "C", "D"):
        label, pins = PAIR_PIN_MAP[letter]
        if not link_detected:
            status = "unknown"
            status_label = "Sin enlace (revisar continuidad)"
        elif speed_mbps >= 1000:
            status = "ok"
            status_label = "Activo (inferido por enlace Gigabit)"
        elif speed_mbps == 100:
            if letter in ("A", "B"):
                status = "ok"
                status_label = "Activo (pares Fast Ethernet 100M)"
            elif supported_max_speed and supported_max_speed >= 1000:
                status = "abnormal"
                status_label = "Sospechoso (NIC Gigabit negociada a 100M)"
            else:
                status = "unknown"
                status_label = "No utilizado en 100BASE-TX"
        else:
            status = "unknown"
            status_label = "Sin telemetría de pares"

        pairs.append(
            CablePairResult(
                pair=label,
                pins=pins,
                status=status,  # type: ignore[arg-type]
                status_label=status_label,
                fault_length_m=None,
            )
        )
    return pairs


async def _run_cmd(cmd: list[str], timeout: float = 12.0) -> tuple[int, str, str]:
    proc = await asyncio.create_subprocess_exec(
        *cmd,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )
    try:
        stdout_b, stderr_b = await asyncio.wait_for(proc.communicate(), timeout=timeout)
    except asyncio.TimeoutError:
        proc.kill()
        return -1, "", "Tiempo de espera agotado al ejecutar el comando."
    return proc.returncode or 0, stdout_b.decode("utf-8", errors="replace"), stderr_b.decode("utf-8", errors="replace")


async def run_cable_diagnostics(interface: str, run_tdr: bool = True) -> CableDiagnosticResult:
    """Ejecuta diagnóstico físico de enlace y, si la NIC/SO lo soporta, test TDR de cable cortado."""
    nics = {n.name: n for n in list_interfaces()}
    nic = nics.get(interface)
    os_name = platform.system()

    if not nic:
        return CableDiagnosticResult(
            interface=interface,
            os_name=os_name,
            link_detected=False,
            speed_mbps=0,
            duplex="unknown",
            tdr_supported=False,
            tdr_message=f"La interfaz '{interface}' no existe en el sistema.",
            overall_status="unknown",
            findings=[f"Interfaz '{interface}' no encontrada."],
        )

    findings: list[str] = list(nic.hints)
    driver_stats: dict[str, int] = {}
    auto_neg: str | None = None
    supported_max_speed: int | None = None
    tdr_supported = False
    tdr_source = "heuristic"
    tdr_message = ""
    pairs: list[CablePairResult] = []
    raw_chunks: list[str] = []
    link_detected = nic.is_up

    if os_name.lower() == "linux":
        ethtool_bin = shutil.which("ethtool")
        if ethtool_bin:
            rc, out, err = await _run_cmd([ethtool_bin, interface], timeout=5.0)
            if rc == 0 and out:
                raw_chunks.append(f"=== ethtool {interface} ===\n{out.strip()}")
                parsed = parse_ethtool_link_info(out)
                auto_neg = parsed["auto_neg"]  # type: ignore[assignment]
                if parsed["link_detected"] is not None:
                    link_detected = bool(parsed["link_detected"])
                if parsed["supported_max_speed"] is not None:
                    supported_max_speed = int(parsed["supported_max_speed"])

            # Estadísticas de errores físicos del driver (CRC, symbol, carrier...)
            rc_s, out_s, _ = await _run_cmd([ethtool_bin, "-S", interface], timeout=5.0)
            if rc_s == 0 and out_s:
                for line in out_s.splitlines():
                    if ":" not in line:
                        continue
                    k, v = line.split(":", 1)
                    key = k.strip()
                    low_k = key.lower()
                    if any(tok in low_k for tok in ("err", "crc", "drop", "carrier", "align", "collision", "fifo", "miss", "symbol")):
                        try:
                            val = int(v.strip())
                            if val > 0:
                                driver_stats[key] = val
                        except ValueError:
                            pass

            if run_tdr:
                rc_t, out_t, err_t = await _run_cmd([ethtool_bin, "--cable-test", interface], timeout=12.0)
                combined = "\n".join(x for x in (out_t.strip(), err_t.strip()) if x)
                if combined:
                    raw_chunks.append(f"=== ethtool --cable-test {interface} ===\n{combined}")
                parsed_pairs = parse_ethtool_cable_test(out_t)
                if rc_t == 0 and parsed_pairs:
                    tdr_supported = True
                    tdr_source = "ethtool_tdr"
                    tdr_message = "Test físico TDR completado mediante ethtool sobre el PHY de la tarjeta de red."
                    pairs = parsed_pairs
                else:
                    low_err = combined.lower()
                    if "operation not permitted" in low_err or "permission denied" in low_err:
                        tdr_message = (
                            "Permisos insuficientes para lanzar TDR por hardware. "
                            "Ejecuta la aplicación con `sudo ./run.sh` para probar continuidad por par."
                        )
                    elif "operation not supported" in low_err or "not supported" in low_err:
                        tdr_message = (
                            "El driver o chip PHY de esta interfaz no expone TDR en Linux "
                            "(habitual en interfaces virtuales, Wi-Fi o adaptadores USB básicos). "
                            "Se muestra diagnóstico heurístico de enlace y errores."
                        )
                    else:
                        tdr_message = f"TDR hardware no disponible ({combined or 'sin respuesta del driver'})."
        else:
            tdr_message = (
                "`ethtool` no está instalado en este Linux. Instálalo con `sudo apt install ethtool` "
                "para habilitar pruebas TDR de cable cortado y estadísticas PHY."
            )

    elif os_name.lower() == "windows":
        ps_bin = shutil.which("powershell") or shutil.which("pwsh")
        if ps_bin:
            ps_script = (
                f"$a = Get-NetAdapter -Name '{interface}' -ErrorAction SilentlyContinue; "
                f"$s = Get-NetAdapterStatistics -Name '{interface}' -ErrorAction SilentlyContinue; "
                "[PSCustomObject]@{"
                "Status=$a.Status; LinkSpeed=$a.LinkSpeed; FullDuplex=$a.FullDuplex; "
                "MediaConnectionState=$a.MediaConnectionState; DriverDesc=$a.InterfaceDescription; "
                "RxErrors=$s.ReceivedPacketErrors; TxErrors=$s.OutboundPacketErrors; "
                "RxDiscards=$s.ReceivedDiscardedPackets; TxDiscards=$s.OutboundDiscardedPackets"
                "} | ConvertTo-Json -Compress"
            )
            rc, out, err = await _run_cmd([ps_bin, "-NoProfile", "-Command", ps_script], timeout=6.0)
            if rc == 0 and out.strip():
                raw_chunks.append(f"=== PowerShell Get-NetAdapter ===\n{out.strip()}")
                try:
                    data = json.loads(out.strip())
                    if str(data.get("MediaConnectionState", "")).lower() == "disconnected":
                        link_detected = False
                    for stat_key in ("RxErrors", "TxErrors", "RxDiscards", "TxDiscards"):
                        val = data.get(stat_key)
                        if isinstance(val, int) and val > 0:
                            driver_stats[stat_key] = val
                except Exception:
                    pass
        tdr_message = (
            "Windows no expone una API estándar de TDR por software a través del SO "
            "(depende de utilidades propietarias Intel PROSet / Realtek). "
            "Se muestra diagnóstico de enlace, velocidad, dúplex y errores de trama."
        )
    else:
        tdr_message = f"Diagnóstico heurístico de enlace en {os_name}."

    if not pairs:
        pairs = _build_heuristic_pairs(link_detected, nic.speed_mbps, supported_max_speed)

    # Evaluación global del estado físico
    fault_pairs = [p for p in pairs if p.status in ("open", "short_same_pair", "short_cross_pair")]
    abnormal_pairs = [p for p in pairs if p.status == "abnormal"]

    if fault_pairs:
        overall = "fault"
        for fp in fault_pairs:
            dist = f" a ~{fp.fault_length_m:.1f} m" if fp.fault_length_m is not None else ""
            findings.append(f"FALLO FÍSICO DETECTADO en {fp.pair} (pines {fp.pins}): {fp.status_label}{dist}.")
    elif not link_detected:
        overall = "disconnected"
        if not any("Sin enlace" in f for f in findings):
            findings.append("No se detecta portadora eléctrica (Link Down). Comprueba latiguillo, roseta y estado del puerto en el switch.")
    elif abnormal_pairs or nic.duplex == "half" or nic.rx_errors > 0 or nic.tx_errors > 0 or driver_stats:
        overall = "degraded"
        if supported_max_speed and supported_max_speed >= 1000 and nic.speed_mbps == 100:
            findings.append(
                "Tu NIC soporta 1000 Mbps pero el enlace ha caído a 100 Mbps: síntoma clásico de un par roto en pines 4-5 o 7-8 (o puerto switch 100M)."
            )
    else:
        overall = "ok"
        findings.append(
            f"Enlace físico estable a {nic.speed_mbps} Mbps ({nic.duplex}) sin errores de trama registrados."
        )

    return CableDiagnosticResult(
        interface=interface,
        os_name=os_name,
        link_detected=link_detected,
        speed_mbps=nic.speed_mbps,
        duplex=nic.duplex,
        auto_negotiation=auto_neg,
        supported_max_speed_mbps=supported_max_speed,
        tdr_supported=tdr_supported,
        tdr_source=tdr_source,
        tdr_message=tdr_message,
        overall_status=overall,  # type: ignore[arg-type]
        pairs=pairs,
        rx_errors=nic.rx_errors,
        tx_errors=nic.tx_errors,
        rx_drops=nic.rx_drops,
        tx_drops=nic.tx_drops,
        driver_stats=driver_stats,
        findings=findings,
        raw_output="\n\n".join(raw_chunks) if raw_chunks else None,
    )
