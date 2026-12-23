"""Interfaz interactiva 100% en terminal (CMD / PowerShell / Linux) para The Other Side."""

from __future__ import annotations

import asyncio
import datetime
import platform
import re
import socket
import sys
import time
from dataclasses import dataclass, field
from typing import Any

from rich import box
from rich.console import Console
from rich.live import Live
from rich.panel import Panel
from rich.prompt import Prompt
from rich.table import Table
from rich.text import Text
from rich.tree import Tree

from the_other_side import __version__
from the_other_side.models import (
    DnsCheckRequest,
    NicInfo,
    PortScanRequest,
    SnmpPortsRequest,
    SnmpTraceRequest,
    WolRequest,
)
from the_other_side.services.autotest import run_port_autotest
from the_other_side.services.discovery import listen_lldp_cdp, scan_arp_neighbors
from the_other_side.services.field_diagnostics import discover_path_mtu, scan_wifi_networks
from the_other_side.services.interfaces import is_admin_user, list_interfaces, run_cable_diagnostics
from the_other_side.services.latency import run_traceroute, sanitize_target, stream_ping
from the_other_side.services.mac_oui import mac_oui_service
from the_other_side.services.mass_profiler import profile_ips_batch
from the_other_side.services.net_utils import (
    calculate_subnet,
    inspect_http_tls,
    multi_ping_round,
    snapshot_link_state,
)
from the_other_side.services.port_tools import run_dns_check, scan_tcp_ports, send_wake_on_lan
from the_other_side.services.reporting import save_mass_profile_csv, save_report_file
from the_other_side.services.security_audit import (
    audit_host_exposure,
    audit_lan_exposure,
    audit_snmp_defaults_batch,
)
from the_other_side.services.snmp_l2 import inspect_switch_ports, trace_l2_switches
from the_other_side.services.topology import (
    build_topology_model,
    render_topology_ascii,
    render_topology_mermaid,
)

MAC_EXTRACT_RE = re.compile(
    r"\b(?:[0-9a-fA-F]{2}[:-]){5}[0-9a-fA-F]{2}\b|"
    r"\b(?:[0-9a-fA-F]{4}\.){2}[0-9a-fA-F]{4}\b|"
    r"\b[0-9a-fA-F]{12}\b|"
    r"\b(?:[0-9a-fA-F]{2}[:-]){2}[0-9a-fA-F]{2}\b"
)

SPARK_BLOCKS = "▁▂▃▄▅▆▇█"

# Documentación contextual invocada con `?` o `<opción>?` (ej: `3?`, `11?`, `d?`)
HELP_DOCS: dict[str, dict[str, str]] = {
    "1": {
        "title": "Auto-Test 1-Clic",
        "short": "Prueba rápida integral del punto de red (L1 + DHCP + GW + DNS + WAN).",
        "detail": "Ejecuta 5 comprobaciones seguidas sobre la interfaz activa: estado físico/velocidad, IPv4 y servidor DHCP, ping + MAC/fabricante del Gateway, latencia DNS y salida a Internet / IP pública.",
        "req": "Sin requisitos especiales.",
        "tip": "Ideal nada más pinchar el cable en una roseta para saber en 2 segundos dónde falla la red.",
    },
    "2": {
        "title": "Enlace y Cable TDR",
        "short": "Velocidad, dúplex, errores RX/TX y mapa de los 4 pares RJ-45.",
        "detail": "Muestra estado físico de los 4 pares (1-2, 3-6, 4-5, 7-8). En Linux lanza `ethtool --cable-test` para detectar pares cortados o en cortocircuito con distancia estimada en metros. En Windows analiza adaptador/estadísticas y heurísticas (ej. caída a 100M en NIC Gigabit).",
        "req": "Linux: `ethtool` + `sudo` para TDR hardware. Windows: sin requisitos extra.",
        "tip": "Si una NIC Gigabit negocia a 100 Mbps, suele indicar corte en el par 4-5 o 7-8.",
    },
    "3": {
        "title": "LLDP / CDP (Switch)",
        "short": "Escucha pasiva en capa 2 para ver qué switch y puerto hay al otro lado.",
        "detail": "Captura anuncios LLDP (IEEE 802.1AB) y Cisco CDP sin enviar tráfico intrusivo. Muestra nombre del switch, puerto remoto, VLAN nativa/voz, PoE, modelo e IP de gestión.",
        "req": "Windows: Npcap (descargable desde `[D] -> 3`) + Administrador. Linux: `sudo`.",
        "tip": "Los switches envían LLDP cada ~30s y CDP cada ~60s; usa 30-60s si no sale en 20s.",
    },
    "4": {
        "title": "Consulta MAC / OUI",
        "short": "Identifica el fabricante y tipo probable de una o varias direcciones MAC.",
        "detail": "Acepta formatos `AA:BB:CC:DD:EE:FF`, `AA-BB-CC...`, Cisco `aaaa.bbbb.cccc` o texto pegado de un switch. Detecta MACs aleatorias (LAA) y protocolos L2 (STP, LLDP, VRRP, HSRP). Usa caché local + APIs online.",
        "req": "Internet opcional (puedes descargar la base completa IEEE offline en `[D] -> 1`).",
        "tip": "Pega varias líneas de `show mac address-table` y extraerá todas las MACs automáticamente.",
    },
    "5": {
        "title": "Red local (ARP)",
        "short": "Lista equipos del segmento local con IP, MAC, fabricante y Gateway.",
        "detail": "Permite leer la tabla ARP actual del sistema o hacer un barrido activo en la subred `/24` para despertar equipos silenciosos y resolver sus fabricantes.",
        "req": "Sin privilegios obligatorios (funciona mediante ARP del kernel).",
        "tip": "Útil para localizar impresoras, cámaras IP o switches recién conectados sin conocer su IP.",
    },
    "6": {
        "title": "Ping y Multi-Ping",
        "short": "Latencia en vivo hacia 1 destino (con gráfica) o varios a la vez.",
        "detail": "Modo 1: ping continuo con RTT, mín/media/máx, jitter, pérdida y gráfica sparkline en terminal. Modo 2 (Multi-Ping): monitoriza hasta 8 IPs a la vez (ej. Gateway + DNS + 1.1.1.1) para ver al instante si un corte es local o del ISP.",
        "req": "Sin requisitos especiales.",
        "tip": "Pulsa Ctrl+C en cualquier momento para parar y exportar el resumen a .md o .txt.",
    },
    "7": {
        "title": "Traceroute / MTR",
        "short": "Saltos L3 hasta un destino con tiempos, jitter, pérdida y MAC local.",
        "detail": "Mide cada salto intermedio hasta la IP o dominio destino, mostrando pérdidas porcentuales, latencia media/mín/máx, jitter, DNS inverso y MAC/fabricante del primer salto (gateway).",
        "req": "Sin requisitos especiales (usa traceroute/tracert o fallback TTL con ping).",
        "tip": "Si el salto 1 ya tiene jitter o pérdida, el problema está en tu enlace/switch local.",
    },
    "8": {
        "title": "Saltos L2 (SNMP)",
        "short": "Sigue una MAC o IP salto a salto entre switches hasta el puerto exacto.",
        "detail": "Consulta por SNMPv2c las tablas MAC (`Q-BRIDGE-MIB`/`BRIDGE-MIB`) y vecinos (`LLDP-MIB`/`CISCO-CDP-MIB`), saltando automáticamente de switch en switch hasta encontrar el puerto de acceso final y reportando VLAN, velocidad y errores RX/TX.",
        "req": "IP de gestión del primer switch y comunidad SNMPv2c (lectura).",
        "tip": "Si antes ejecutaste `[3]` (LLDP/CDP), te sugerirá automáticamente la IP de gestión del switch.",
    },
    "9": {
        "title": "Puertos Switch (SNMP)",
        "short": "Inspecciona todos los puertos de un switch (estado, alias, errores, vecinos).",
        "detail": "Lista la tabla completa de interfaces de un switch por SNMPv2c (`ifName`, `ifAlias`, `Admin/Oper`, velocidad, errores RX/TX y vecinos LLDP/CDP) con filtro rápido para ver solo puertos UP o solo puertos con errores físicos.",
        "req": "IP de gestión del switch y comunidad SNMPv2c.",
        "tip": "El filtro 'Solo con errores' detecta en segundos latiguillos o rosetas defectuosas en todo un armario.",
    },
    "10": {
        "title": "Escáner Puertos TCP",
        "short": "Escanea puertos TCP y captura banners SSH/HTTP y certificados TLS.",
        "detail": "Incluye perfil de Infraestructura (SSH, Telnet, HTTP/S, SMB, RDP, SNMP, Winbox, RTSP, JetDirect 9100, SIP...), Comunes (30 puertos) o rango personalizado. Extrae banners y títulos web para identificar qué equipo responde.",
        "req": "Sin requisitos especiales (descarga el catálogo IANA en `[D] -> 2` para miles de servicios offline).",
        "tip": "Perfecto para identificar una IP desconocida cuando el ping está bloqueado o no tiene DNS.",
    },
    "11": {
        "title": "DNS y Calc. Subredes",
        "short": "Comparador de servidores DNS + Calculadora CIDR / Wildcard / Subredes.",
        "detail": "Subopción 1: compara tiempos de resolución UDP entre el DNS del sistema, 1.1.1.1, 8.8.8.8 o tu DC interno. Subopción 2: calcula red, broadcast, máscara, wildcard (Cisco ACL/OSPF), rango utilizable y división en subredes.",
        "req": "Sin requisitos especiales (la calculadora funciona 100% offline).",
        "tip": "Acepta tanto `10.20.30.45/26` como `10.20.30.45 255.255.255.192`.",
    },
    "12": {
        "title": "HTTP / SSL y Wake-on-LAN",
        "short": "Tiempos HTTP/HTTPS + caducidad de certificado SSL + Magic Packet WoL.",
        "detail": "Subopción 1: desglosa tiempos DNS, TCP, TLS y TTFB de una URL o panel web, mostrando código HTTP, servidor, CN/Emisor/SANs del certificado y días restantes hasta su caducidad. Subopción 2: envía un Magic Packet UDP (102 bytes) para encender equipos por MAC.",
        "req": "Sin requisitos especiales.",
        "tip": "Soporta certificados autofirmados (muy habitual en firewalls, iDRAC/iLO y switches).",
    },
    "13": {
        "title": "Monitor Cable / Flaps",
        "short": "Vigila en vivo caídas de enlace, cambios de velocidad y errores RX/TX.",
        "detail": "Comprueba la interfaz activa cada 0,5 s registrando con hora exacta cualquier caída UP/DOWN (flap), bajada de velocidad (ej. 1000M -> 100M) o incremento en los contadores de errores RX/TX.",
        "req": "Sin requisitos especiales.",
        "tip": "Enciéndelo mientras mueves un latiguillo o conector RJ-45 sospechoso para cazar malos contactos.",
    },
    "14": {
        "title": "Wi-Fi y Path-MTU",
        "short": "Analizador Wi-Fi (canales/señal/seguridad) + Path-MTU (VPN/fragmentación).",
        "detail": "Subopción 1 (Wi-Fi): escanea SSIDs/BSSIDs cercanos con fabricante OUI, señal (dBm/%), seguridad (alerta Open/WEP/TKIP) y saturación de canales recomendando el mejor canal 2.4 GHz (1, 6 u 11). Subopción 2 (Path-MTU): búsqueda binaria ICMP con bit DF para hallar el MTU máximo sin fragmentar (1500, 1492 PPPoE, túneles VPN IPSec/WireGuard o Jumbo 9000) y el TCP MSS recomendado.",
        "req": "Wi-Fi: adaptador Wi-Fi activo (Windows `netsh` / Linux `nmcli`). Path-MTU: destino con ICMP permitido.",
        "tip": "Si una VPN conecta pero las webs HTTPS o RDP se quedan colgados, usa Path-MTU para detectar fragmentación.",
    },
    "15": {
        "title": "Mapa de Topología",
        "short": "Dibuja el mapa de red en ASCII y genera diagrama Mermaid para informes .md.",
        "detail": "Combina automáticamente todos los hallazgos de la sesión (NIC local, switch LLDP/CDP con puerto/VLAN, saltos SNMP L2, Gateway, ruta Traceroute L3, vecinos ARP, Wi-Fi conectado y alertas de [S] Ciber) en un árbol ASCII para terminal/.txt y un diagrama Mermaid listo para GitHub, Obsidian o documentación en .md.",
        "req": "Sin requisitos especiales (si no has ejecutado pruebas aún, ofrece un barrido ARP rápido).",
        "tip": "Ejecuta primero [1], [3] o [5] y luego [15] para sacar un plano listo para adjuntar al ticket.",
    },
    "16": {
        "title": "Perfilar IPs (Masivo 360°)",
        "short": "Saca toda la info posible en paralelo de muchas IPs (MAC, NetBIOS, SNMP, puertos, riesgo) + Excel .csv.",
        "detail": "Acepta una subred CIDR (/24), rango (192.168.1.1-50), lista pegada o archivo .txt/.csv. En pocos segundos analiza cada IP en paralelo: RTT/TTL (SO), MAC + fabricante OUI, DNS PTR, nombre/dominio NetBIOS (UDP/137), SNMP sysName/sysDescr, 22 puertos clave con banners/HTTP/TLS, clasificación automática del dispositivo, nivel de riesgo y comandos de bastionado.",
        "req": "Sin dependencias extra ni privilegios obligatorios (usar en redes propias o autorizadas).",
        "tip": "Permite exportar directo a Excel (.csv UTF-8), .md o .txt, y alimenta automáticamente el Mapa de Topología [15].",
    },
    "s": {
        "title": "Ciber / Auditoría defensiva",
        "short": "Auditoría de servicios inseguros, puertos de riesgo y SNMP por defecto.",
        "detail": "Abre el submenú defensivo de ciberseguridad con 3 pruebas: (1) Auditoría de exposición de un equipo (Telnet, FTP, SMB, RDP, VNC, Docker 2375, Redis/Mongo/SQL, HTTP plano, detección de SSHv1 y SNMP public/private), (2) Barrido de exposición en red local /24 y (3) Comprobación en lote de comunidades SNMP por defecto.",
        "req": "Usar únicamente en redes propias o con autorización expresa. Sin dependencias extra.",
        "tip": "Clasifica cada hallazgo en CRITICO/ALTO/MEDIO/BAJO con recomendación de bastionado y permite exportar a .md o .txt.",
    },
    "c": {
        "title": "Configuración / Interfaz",
        "short": "Cambia la interfaz activa (Wi-Fi / Cable) y configura el filtro de opciones de cable.",
        "detail": "Muestra todas las tarjetas de red con su tipo (Wi-Fi, Cable o Virtual), estado UP/DOWN, velocidad e IPv4. Al elegir una interfaz Wi-Fi oculta automáticamente las pruebas exclusivas de cable (TDR, LLDP/CDP y Flaps); también puedes alternar este filtro con la tecla `m`.",
        "req": "Sin requisitos especiales.",
        "tip": "Usa [C] en cualquier momento al pasar de Wi-Fi a un adaptador Ethernet USB-C.",
    },
    "d": {
        "title": "Complementos y Descargas",
        "short": "Descarga bajo demanda IEEE OUI, puertos IANA, Npcap o actualizaciones.",
        "detail": "Mantiene el ejecutable ligero descargando solo lo que necesites: base completa IEEE (+37.000 MACs offline), catálogo TCP IANA, instalador oficial de Npcap en Windows y comprobador de nuevas versiones en GitHub Releases.",
        "req": "Acceso a Internet en el momento de la descarga.",
        "tip": "Descarga las bases IEEE e IANA en la oficina para llevarlas 100% offline a clientes sin internet.",
    },
    "e": {
        "title": "Exportar sesión (.md / .txt)",
        "short": "Guarda todos los diagnósticos acumulados de la sesión en un único archivo.",
        "detail": "Genera un informe estructurado en Markdown (`.md`) o texto plano (`.txt`) con todas las pruebas ejecutadas durante la sesión actual, listo para adjuntar a un ticket o correo.",
        "req": "Haber ejecutado al menos una prueba en la sesión.",
        "tip": "También puedes exportar cada prueba por separado nada más terminar su ejecución.",
    },
    "0": {
        "title": "Salir",
        "short": "Cierra The Other Side de forma limpia.",
        "detail": "Finaliza la aplicación y devuelve el control a la terminal.",
        "req": "Ninguno.",
        "tip": "Si quieres guardar tus pruebas antes de salir, pulsa `E`.",
    },
}


def parse_menu_input(raw: str) -> tuple[str, bool]:
    """Interpreta la entrada del usuario soportando `?`, `<opción>?`, `?<opción>` y `help <opción>`."""
    text = (raw or "").strip().lower()
    if not text:
        return "", False
    if text in ("?", "help", "ayuda", "h"):
        return "?", True
    if text.endswith("?"):
        target = text[:-1].strip()
        return (target or "?"), True
    if text.startswith("?"):
        target = text[1:].strip()
        return (target or "?"), True
    if text.startswith(("help ", "ayuda ")):
        target = text.split(None, 1)[1].strip()
        return (target or "?"), True
    return text, False


WIRED_ONLY_OPTIONS: set[str] = {"2", "3", "13"}


@dataclass
class TerminalSession:
    """Almacena la interfaz activa y los resultados acumulados para exportar informes."""

    hostname: str = field(default_factory=socket.gethostname)
    os_name: str = field(default_factory=platform.system)
    selected_interface: str | None = None
    show_wired_on_wifi: bool = False
    last_switch_ip: str | None = None
    last_mac: str | None = None
    results: dict[str, Any] = field(default_factory=dict)

    def build_payload(self, extra: dict[str, Any] | None = None) -> dict[str, Any]:
        base: dict[str, Any] = {
            "hostname": self.hostname,
            "os_name": self.os_name,
            "interface": self.selected_interface or "N/D",
        }
        if extra is not None:
            base.update(extra)
        else:
            base.update(self.results)
        return base


def _format_speed(mbps: int | None) -> str:
    if not mbps or mbps <= 0:
        return "N/D"
    if mbps >= 1000:
        gbps = mbps / 1000
        return f"{int(gbps)}G" if gbps.is_integer() else f"{gbps:.1f}G"
    return f"{mbps}M"


def _nic_kind_label(nic: NicInfo | None) -> str:
    if not nic:
        return "N/D"
    if nic.is_wireless:
        return "Wi-Fi"
    if nic.is_virtual_guess:
        return "Virtual"
    return "Cable"


def _hide_wired_options(nic: NicInfo | None, session: TerminalSession) -> bool:
    return bool(nic and nic.is_wireless and not session.show_wired_on_wifi)


def _sparkline(values: list[float | None]) -> str:
    valid = [v for v in values if v is not None]
    if not valid:
        return ""
    lo, hi = min(valid), max(valid)
    span = max(hi - lo, 0.5)
    chars: list[str] = []
    for v in values[-40:]:
        if v is None:
            chars.append("[red]x[/red]")
        else:
            idx = int(((v - lo) / span) * (len(SPARK_BLOCKS) - 1))
            idx = max(0, min(len(SPARK_BLOCKS) - 1, idx))
            chars.append(f"[cyan]{SPARK_BLOCKS[idx]}[/cyan]")
    return "".join(chars)


def _extract_mac_candidates(text: str) -> list[str]:
    matches = MAC_EXTRACT_RE.findall(text or "")
    if matches:
        seen: list[str] = []
        for m in matches:
            if m not in seen:
                seen.append(m)
        return seen
    cleaned = (text or "").strip()
    return [cleaned] if cleaned else []


def _get_active_nic(session: TerminalSession) -> NicInfo | None:
    nics = list_interfaces()
    if not nics:
        return None
    if session.selected_interface:
        for n in nics:
            if n.name == session.selected_interface:
                return n
    session.selected_interface = nics[0].name
    return nics[0]


def _render_banner(console: Console, session: TerminalSession) -> None:
    admin = is_admin_user()
    oui = mac_oui_service.stats()
    total_oui = oui["builtin_count"] + oui["cached_count"]
    priv = "[green]Admin/Root[/green]" if admin else "[yellow]Estándar[/yellow]"
    body = Text.from_markup(
        f"[bold cyan]THE OTHER SIDE[/bold cyan] [dim]v{__version__}[/dim] — Diagnóstico de red y ciberseguridad en campo.\n"
        f"[dim]SO:[/dim] {session.os_name} ({priv})  |  [dim]Base OUI:[/dim] {total_oui} fabricantes"
    )
    console.print(Panel(body, border_style="cyan", box=box.ROUNDED, padding=(0, 2)))


def _render_main_menu(console: Console, session: TerminalSession) -> None:
    """Barra superior [C] Config + Menú compacto adaptable (oculta opciones de cable en Wi-Fi)."""
    nic = _get_active_nic(session)
    hide_wired = _hide_wired_options(nic, session)

    # Barra superior de configuración / interfaz activa
    if nic:
        kind = _nic_kind_label(nic)
        badge = "Inalámbrica" if nic.is_wireless else kind
        kind_style = "bold yellow" if nic.is_wireless else ("dim" if nic.is_virtual_guess else "bold green")
        st_lbl = "[green]UP[/green]" if nic.is_up else "[red]DOWN[/red]"
        ip_lbl = nic.ipv4[0] if nic.ipv4 else "sin IP"
        gw_lbl = nic.gateway or "—"
        cfg_line = (
            f"[bold cyan]\\[C][/bold cyan] [bold]{nic.name}[/bold] "
            f"[{kind_style}]({badge})[/{kind_style}] {st_lbl} {_format_speed(nic.speed_mbps)} · "
            f"{ip_lbl}  |  [dim]GW:[/dim] {gw_lbl}"
        )
        cfg_title = f"[bold cyan]Config \\[C] · Modo {'Inalámbrico (Wi-Fi)' if hide_wired else kind}[/bold cyan]"
    else:
        cfg_line = "[bold cyan]\\[C][/bold cyan] [red]Sin interfaz activa[/red] (pulsa C para configurar)"
        cfg_title = "[bold cyan]Config \\[C][/bold cyan]"

    console.print(
        Panel(
            Text.from_markup(cfg_line),
            title=cfg_title,
            border_style="cyan",
            box=box.ROUNDED,
            padding=(0, 1),
        )
    )

    grid = Table.grid(expand=True, padding=(0, 2))
    grid.add_column(ratio=1)
    grid.add_column(ratio=1)

    if hide_wired:
        # En interfaz inalámbrica (Wi-Fi) se ocultan las opciones exclusivas de cable: 2 (TDR), 3 (LLDP/CDP), 13 (Flaps cable)
        left_items = [
            ("1", "Auto-Test 1-Clic"),
            ("4", "Consulta MAC / OUI"),
            ("5", "Red local (ARP)"),
            ("6", "Ping y Multi-Ping"),
            ("7", "Traceroute / MTR"),
            ("8", "Saltos L2 (SNMP)"),
            ("9", "Puertos Switch (SNMP)"),
        ]
        right_items = [
            ("10", "Escáner Puertos TCP"),
            ("11", "DNS y Calc. Subredes"),
            ("12", "HTTP / SSL y Wake-on-LAN"),
            ("14", "Wi-Fi y Path-MTU"),
            ("15", "Mapa de Topología"),
            ("16", "Perfilar IPs (Masivo 360°)"),
            ("S", "Ciber / Auditoría"),
        ]
    else:
        left_items = [
            ("1", "Auto-Test 1-Clic"),
            ("2", "Enlace y Cable TDR"),
            ("3", "LLDP / CDP (Switch)"),
            ("4", "Consulta MAC / OUI"),
            ("5", "Red local (ARP)"),
            ("6", "Ping y Multi-Ping"),
            ("7", "Traceroute / MTR"),
            ("8", "Saltos L2 (SNMP)"),
            ("9", "Puertos Switch (SNMP)"),
        ]
        right_items = [
            ("10", "Escáner Puertos TCP"),
            ("11", "DNS y Calc. Subredes"),
            ("12", "HTTP / SSL y Wake-on-LAN"),
            ("13", "Monitor Cable / Flaps"),
            ("14", "Wi-Fi y Path-MTU"),
            ("15", "Mapa de Topología"),
            ("16", "Perfilar IPs (Masivo 360°)"),
            ("", ""),
            ("S", "Ciber / Auditoría"),
        ]

    for (lk, lt), (rk, rt) in zip(left_items, right_items):
        left_cell = f"[bold yellow]\\[{lk:>2}][/bold yellow] {lt}" if lk else ""
        if rk == "S":
            right_cell = f"[bold magenta]\\[{rk:>2}][/bold magenta] [bold]{rt}[/bold]"
        elif rk == "16":
            right_cell = f"[bold cyan]\\[{rk:>2}][/bold cyan] [bold]{rt}[/bold]"
        else:
            right_cell = f"[bold yellow]\\[{rk:>2}][/bold yellow] {rt}" if rk else ""
        grid.add_row(left_cell, right_cell)

    res_count = len(session.results)
    footer = (
        f"[bold cyan]\\[C][/bold cyan] Config  "
        f"[bold cyan]\\[D][/bold cyan] Descargas  "
        f"[bold cyan]\\[E][/bold cyan] Exportar({res_count})  "
        f"[bold green]\\[?][/bold green] Ayuda  "
        f"[bold red]\\[0][/bold red] Salir"
    )

    console.print(
        Panel(
            grid,
            title="[bold]Menú Principal[/bold]",
            subtitle=footer,
            border_style="blue",
            box=box.ROUNDED,
            padding=(0, 1),
        )
    )


def _render_help(console: Console, topic: str, hide_wired: bool = False) -> None:
    """Muestra ayuda general (`?`) o ayuda contextual detallada de una opción (`3?`, `16?`, `s?`, `c?`)."""
    if topic == "?":
        tbl = Table(title="Ayuda rápida (escribe <opción>? para detalles, ej: 14?, 16? o s?)", box=box.SIMPLE_HEAVY, expand=True)
        tbl.add_column("Opción", style="bold yellow", width=8, justify="center")
        tbl.add_column("Herramienta", style="bold", width=26)
        tbl.add_column("Resumen")
        for key in ("1", "2", "3", "4", "5", "6", "7", "8", "9", "10", "11", "12", "13", "14", "15", "16", "s", "c", "d", "e", "0"):
            if hide_wired and key in WIRED_ONLY_OPTIONS:
                continue
            doc = HELP_DOCS[key]
            tbl.add_row(key.upper(), doc["title"], doc["short"])
        console.print(tbl)
        if hide_wired:
            console.print("[dim]Nota: opciones exclusivas de cable (2, 3, 13) ocultas en modo Wi-Fi. Pulsa [C] para cambiar de interfaz.[/dim]")
        return

    doc = HELP_DOCS.get(topic.lower())
    if not doc:
        console.print(f"[yellow]No hay ayuda para '{topic}'. Escribe '?' para ver todas las opciones.[/yellow]")
        return

    body = (
        f"[bold]Qué hace:[/bold] {doc['detail']}\n"
        f"[bold]Requisitos:[/bold] {doc['req']}\n"
        f"[bold]Consejo:[/bold] [cyan]{doc['tip']}[/cyan]"
    )
    console.print(Panel(body, title=f"Ayuda — [{topic.upper()}] {doc['title']}", border_style="green", box=box.ROUNDED))


def _offer_export(console: Console, session: TerminalSession, single_payload: dict[str, Any], prefix: str) -> None:
    """Ofrece al usuario exportar el resultado recién obtenido a .md o .txt."""
    choice = Prompt.ask(
        "\n¿Exportar? [bold cyan]\\[m][/bold cyan] .md / [bold cyan]\\[t][/bold cyan] .txt / [dim]\\[Enter][/dim] Seguir",
        default="",
        show_default=False,
    ).strip().lower()

    if choice not in ("m", "md", "t", "txt"):
        return

    fmt = "txt" if choice in ("t", "txt") else "md"
    custom = Prompt.ask(
        f"Archivo destino (Enter = automático .{fmt})",
        default="",
        show_default=False,
    ).strip()

    try:
        saved = save_report_file(
            session.build_payload(single_payload),
            fmt=fmt,  # type: ignore[arg-type]
            output_path=custom or None,
            prefix=prefix,
        )
        console.print(f"[bold green]Guardado en:[/bold green] {saved}")
    except Exception as exc:
        console.print(f"[bold red]No se pudo guardar:[/bold red] {exc}")


# ---------------------------------------------------------------------------
# Opciones 1 a 13
# ---------------------------------------------------------------------------

async def _action_autotest(console: Console, session: TerminalSession) -> None:
    nic = _get_active_nic(session)
    if not nic:
        console.print("[red]No hay interfaces de red disponibles.[/red]")
        return

    domain = Prompt.ask("Dominio DNS de prueba", default="cloudflare.com").strip() or "cloudflare.com"
    with console.status(f"[cyan]Ejecutando Auto-Test en {nic.name}...[/cyan]"):
        res = await run_port_autotest(nic.name, dns_test_domain=domain, check_public_ip=True)

    session.results["autotest"] = res.model_dump()
    color_map = {"pass": "green", "warn": "yellow", "fail": "red", "skip": "dim"}
    oc = color_map.get(res.overall_status, "white")
    console.print(
        Panel(
            f"[bold {oc}]GLOBAL: {res.overall_status.upper()}[/bold {oc}] ({res.duration_ms} ms) | "
            f"IP: {res.ipv4 or '—'} | GW: {res.gateway_ip or '—'} | DHCP: {res.dhcp_server or 'N/D'} | WAN: {res.public_ip or 'N/D'}",
            title=f"Auto-Test — {res.interface}",
            border_style=oc,
        )
    )

    tbl = Table(box=box.SIMPLE_HEAVY, expand=True)
    tbl.add_column("Prueba", style="bold")
    tbl.add_column("Estado", width=8, justify="center")
    tbl.add_column("ms", width=9, justify="right")
    tbl.add_column("Resumen")
    for st in res.steps:
        c = color_map.get(st.status, "white")
        tbl.add_row(st.name, f"[bold {c}]{st.status.upper()}[/bold {c}]", f"{st.latency_ms}" if st.latency_ms is not None else "—", st.summary)
    console.print(tbl)
    _offer_export(console, session, {"autotest": res.model_dump()}, prefix="autotest")


async def _action_cable_test(console: Console, session: TerminalSession) -> None:
    nic = _get_active_nic(session)
    if not nic:
        console.print("[red]No hay interfaces de red disponibles.[/red]")
        return

    with console.status(f"[cyan]Analizando enlace y cable TDR en {nic.name}...[/cyan]"):
        res = await run_cable_diagnostics(nic.name, run_tdr=True)

    session.results["cable"] = res.model_dump()
    st_col = {"ok": "green", "degraded": "yellow", "fault": "red", "disconnected": "red"}.get(res.overall_status, "white")
    console.print(
        Panel(
            f"NIC: [bold]{res.interface}[/bold] | {'[green]UP[/green]' if res.link_detected else '[red]DOWN[/red]'} | "
            f"{_format_speed(res.speed_mbps)} ({res.duplex}) | Err RX/TX: {res.rx_errors}/{res.tx_errors} | "
            f"Global: [bold {st_col}]{res.overall_status.upper()}[/bold {st_col}] ({res.tdr_source})",
            title="Enlace Físico y Cable TDR",
            border_style=st_col,
        )
    )
    if res.tdr_message:
        console.print(f"[yellow]Nota:[/yellow] {res.tdr_message}")

    tbl = Table(title="Pares RJ-45 (T568B)", box=box.ROUNDED, expand=True)
    tbl.add_column("Par", style="bold", no_wrap=True)
    tbl.add_column("Pines", justify="center", width=7)
    tbl.add_column("Cableado visual", width=29, no_wrap=True)
    tbl.add_column("Estado")
    tbl.add_column("Distancia", justify="right", width=11)

    for p in res.pairs:
        if p.status == "ok":
            wire, st_txt = "[green]NIC ═══════════════ EXTREMO[/green]", f"[green]{p.status_label}[/green]"
        elif p.status in ("open", "short_same_pair", "short_cross_pair"):
            wire, st_txt = "[red]NIC ══════ X · · · EXTREMO[/red]", f"[bold red]{p.status_label}[/bold red]"
        elif p.status == "abnormal":
            wire, st_txt = "[yellow]NIC ══════ ! ══════ EXTREMO[/yellow]", f"[yellow]{p.status_label}[/yellow]"
        else:
            wire, st_txt = "[dim]NIC - - - - - - - - EXTREMO[/dim]", f"[dim]{p.status_label}[/dim]"
        dist = f"[bold red]{p.fault_length_m:.1f} m[/bold red]" if p.fault_length_m is not None else "—"
        tbl.add_row(p.pair, p.pins, wire, st_txt, dist)
    console.print(tbl)

    for f in res.findings:
        console.print(f"  • {f}")
    _offer_export(console, session, {"cable": res.model_dump()}, prefix="cable-tdr")


async def _action_lldp_cdp(console: Console, session: TerminalSession) -> None:
    nic = _get_active_nic(session)
    if not nic:
        console.print("[red]No hay interfaces de red disponibles.[/red]")
        return

    dur_str = Prompt.ask("Segundos de escucha LLDP/CDP", default="20").strip()
    try:
        duration = max(2.0, min(65.0, float(dur_str)))
    except ValueError:
        duration = 20.0

    with console.status(f"[cyan]Escuchando LLDP/CDP en {nic.name} ({duration:.0f}s)...[/cyan]"):
        res = await listen_lldp_cdp(nic.name, duration_sec=duration)

    session.results["neighbors"] = [n.model_dump() for n in res.neighbors]
    for w in res.warnings:
        console.print(f"[yellow]Aviso:[/yellow] {w}")

    if res.capture_method == "npcap_missing":
        ans = Prompt.ask("¿Descargar y abrir el instalador oficial de Npcap ahora? (s/n)", default="s").strip().lower()
        if ans in ("s", "si", "sí", "y", "yes"):
            from the_other_side.services.addons import download_and_launch_npcap

            with console.status("[cyan]Descargando instalador oficial de Npcap...[/cyan]"):
                dl = await download_and_launch_npcap(launch=True)
            console.print(f"[{'green' if dl['downloaded'] else 'yellow'}]{dl['message']}[/]")
        return

    if not res.neighbors:
        console.print("[dim]No se capturaron anuncios LLDP ni CDP.[/dim]")
        return

    for nb in res.neighbors:
        if nb.management_ips:
            session.last_switch_ip = nb.management_ips[0]
        body = (
            f"[bold]Switch:[/bold] {nb.system_name or 'Desconocido'} ([cyan]{nb.protocol}[/cyan])  |  "
            f"[bold]Puerto:[/bold] [green]{nb.port_id or 'N/D'}[/green]\n"
            f"[bold]VLAN / Voz:[/bold] {nb.vlan_id or '—'} / {nb.voice_vlan_id or '—'}  |  "
            f"[bold]IP gestión:[/bold] {', '.join(nb.management_ips) or '—'}\n"
            f"[bold]MAC:[/bold] {nb.source_mac} ({nb.source_vendor or 'Desconocido'})  |  "
            f"[bold]PoE:[/bold] {nb.poe_info or '—'}"
        )
        if nb.platform:
            body += f"\n[bold]Modelo:[/bold] {nb.platform}"
        console.print(Panel(body, title=f"Vecino {nb.protocol} ({nb.interface})", border_style="green"))

    _offer_export(console, session, {"neighbors": [n.model_dump() for n in res.neighbors]}, prefix="lldp-cdp")


async def _action_mac_oui(console: Console, session: TerminalSession) -> None:
    raw = Prompt.ask("MAC(s) o texto pegado (escribe 'sync' para descargar base IEEE offline)").strip()
    if raw.lower() == "sync":
        with console.status("[cyan]Descargando base oficial IEEE OUI...[/cyan]"):
            try:
                info = await mac_oui_service.sync_ieee_oui_database()
                console.print(f"[bold green]OK:[/bold green] {info['imported']} fabricantes guardados offline.")
            except Exception as exc:
                console.print(f"[bold red]Error:[/bold red] {exc}")
        return

    candidates = _extract_mac_candidates(raw)
    if not candidates:
        console.print("[yellow]No se introdujo ninguna MAC.[/yellow]")
        return

    online_ans = Prompt.ask("¿Consultar online si no está en caché? (s/n)", default="s").strip().lower()
    allow_online = online_ans in ("s", "si", "sí", "y", "yes")

    with console.status(f"[cyan]Resolviendo {len(candidates)} MAC(s)...[/cyan]"):
        results = await mac_oui_service.lookup_many(candidates, allow_online=allow_online)

    dumped = [r.model_dump() for r in results]
    session.results["mac_lookups"] = dumped
    for r in results:
        if r.is_valid:
            session.last_mac = r.mac
            break

    tbl = Table(title="MAC / OUI", box=box.ROUNDED, expand=True)
    tbl.add_column("MAC", style="bold cyan", no_wrap=True)
    tbl.add_column("Fabricante", style="bold")
    tbl.add_column("Fuente", width=10)
    tbl.add_column("Tipo / Notas")
    for r in results:
        sc = "green" if r.source in ("cache", "builtin", "online", "special") else "yellow"
        extra = " | ".join([x for x in [r.device_hint, *r.notes] if x]) or "—"
        tbl.add_row(r.mac or r.query, r.vendor, f"[{sc}]{r.source}[/{sc}]", extra)
    console.print(tbl)
    _offer_export(console, session, {"mac_lookups": dumped}, prefix="mac-oui")


async def _action_arp_scan(console: Console, session: TerminalSession) -> None:
    nic = _get_active_nic(session)
    iface = nic.name if nic else None
    mode = Prompt.ask("Modo: [1] Tabla ARP pasiva / [2] Escaneo activo /24", choices=["1", "2"], default="1")

    with console.status("[cyan]Leyendo vecinos ARP...[/cyan]"):
        res = await scan_arp_neighbors(interface=iface, active_scan=(mode == "2"), allow_online_oui=True)

    dumped = [e.model_dump() for e in res.entries]
    session.results["arp_entries"] = dumped
    for w in res.warnings:
        console.print(f"[yellow]Aviso:[/yellow] {w}")

    if not res.entries:
        console.print("[dim]No hay entradas ARP en esta interfaz.[/dim]")
        return

    tbl = Table(title=f"ARP ({len(res.entries)} equipos · {res.subnet or 'global'})", box=box.ROUNDED, expand=True)
    tbl.add_column("IP", style="bold cyan", no_wrap=True)
    tbl.add_column("MAC", style="bold", no_wrap=True)
    tbl.add_column("Fabricante")
    tbl.add_column("Rol / Estado")
    for e in res.entries:
        parts = []
        if e.is_gateway:
            parts.append("[bold green]GW[/bold green]")
        if e.is_locally_administered:
            parts.append("[yellow]LAA[/yellow]")
        if e.state:
            parts.append(f"[dim]{e.state}[/dim]")
        tbl.add_row(e.ip, e.mac, e.vendor, " ".join(parts) or "—")
    console.print(tbl)
    _offer_export(console, session, {"arp_entries": dumped}, prefix="arp-scan")


async def _action_ping_or_multiping(console: Console, session: TerminalSession) -> None:
    nic = _get_active_nic(session)
    gw = nic.gateway if (nic and nic.gateway) else "1.1.1.1"
    mode = Prompt.ask("Modo: [1] Ping continuo (1 destino) / [2] Multi-Ping simultáneo", choices=["1", "2"], default="1")

    if mode == "2":
        default_list = f"{gw}, 1.1.1.1, 8.8.8.8" if gw not in ("1.1.1.1", "8.8.8.8") else "1.1.1.1, 8.8.8.8"
        raw = Prompt.ask("Destinos separados por coma (máx. 8)", default=default_list).strip()
        targets = [t.strip() for t in raw.split(",") if t.strip()][:8]
        if not targets:
            return
        rounds_s = Prompt.ask("Rondas (0 = continuo hasta Ctrl+C)", default="10").strip()
        max_rounds = int(rounds_s) if rounds_s.isdigit() else 10

        stats: dict[str, dict[str, Any]] = {
            t: {"target": t, "sent": 0, "received": 0, "rtts": [], "last_ms": None, "error": None}
            for t in targets
        }

        def _render_mp_table(round_num: int) -> Table:
            tbl = Table(title=f"Multi-Ping simultáneo — Ronda #{round_num} (Ctrl+C para parar)", box=box.ROUNDED, expand=True)
            tbl.add_column("Destino", style="bold cyan")
            tbl.add_column("Env/Rec", justify="center", width=10)
            tbl.add_column("Pérdida", justify="right", width=9)
            tbl.add_column("Último", justify="right", width=11)
            tbl.add_column("Media", justify="right", width=11)
            tbl.add_column("Estado")
            for t in targets:
                st = stats[t]
                loss = round(((st["sent"] - st["received"]) / st["sent"]) * 100.0, 1) if st["sent"] else 0.0
                avg = round(sum(st["rtts"]) / len(st["rtts"]), 2) if st["rtts"] else None
                lcol = "red" if loss > 5 else ("yellow" if loss > 0 else "green")
                last_txt = f"[green]{st['last_ms']} ms[/green]" if st["last_ms"] is not None else "[red]TIMEOUT[/red]"
                tbl.add_row(
                    t,
                    f"{st['sent']}/{st['received']}",
                    f"[{lcol}]{loss}%[/{lcol}]",
                    last_txt,
                    f"{avg} ms" if avg is not None else "—",
                    st["error"] or "[green]OK[/green]",
                )
            return tbl

        rnum = 0
        try:
            with Live(_render_mp_table(0), console=console, refresh_per_second=4) as live:
                while max_rounds <= 0 or rnum < max_rounds:
                    rnum += 1
                    t0 = time.monotonic()
                    results = await multi_ping_round(targets, timeout_sec=1.2)
                    for item in results:
                        st = stats[item["target"]]
                        st["sent"] += 1
                        if item["success"] and item["rtt_ms"] is not None:
                            st["received"] += 1
                            st["rtts"].append(item["rtt_ms"])
                            st["last_ms"] = item["rtt_ms"]
                            st["error"] = None
                        else:
                            st["last_ms"] = None
                            st["error"] = item["error"] or "Sin respuesta"
                    live.update(_render_mp_table(rnum))
                    wait = max(0.1, 1.0 - (time.monotonic() - t0))
                    if max_rounds <= 0 or rnum < max_rounds:
                        await asyncio.sleep(wait)
        except (KeyboardInterrupt, asyncio.CancelledError):
            console.print("[yellow]Multi-Ping detenido.[/yellow]")

        summary = [
            {
                "target": t,
                "sent": stats[t]["sent"],
                "received": stats[t]["received"],
                "loss_pct": round(((stats[t]["sent"] - stats[t]["received"]) / stats[t]["sent"]) * 100.0, 1) if stats[t]["sent"] else 0.0,
                "avg_ms": round(sum(stats[t]["rtts"]) / len(stats[t]["rtts"]), 2) if stats[t]["rtts"] else None,
                "last_ms": stats[t]["last_ms"],
            }
            for t in targets
        ]
        session.results["multi_ping"] = summary
        _offer_export(console, session, {"multi_ping": summary}, prefix="multiping")
        return

    # Modo 1: Ping continuo con sparkline
    target = Prompt.ask("IP o dominio", default=gw).strip() or gw
    try:
        sanitize_target(target)
    except ValueError as exc:
        console.print(f"[red]{exc}[/red]")
        return

    count_str = Prompt.ask("Número de pings (0 = hasta Ctrl+C)", default="10").strip()
    max_count = max(0, int(count_str)) if count_str.isdigit() else 10
    rtts_history: list[float | None] = []
    last_sample = None

    def _build_live_panel(sample: Any) -> Panel:
        if sample is None:
            return Panel("Esperando respuesta...", title=f"Ping -> {target}", border_style="cyan")
        st_txt = f"[green]{sample.rtt_ms} ms[/green]" if sample.success else f"[bold red]PÉRDIDA[/bold red]"
        lcol = "red" if sample.loss_pct > 5 else ("yellow" if sample.loss_pct > 0 else "green")
        text = (
            f"[bold]{sample.target}[/bold] ({sample.resolved_ip or '—'}) | "
            f"Env: {sample.sent} Rec: {sample.received} Pérd: [bold {lcol}]{sample.loss_pct}%[/bold {lcol}]\n"
            f"Último: {st_txt} | Mín/Med/Máx: [cyan]{sample.min_ms or '—'}/{sample.avg_ms or '—'}/{sample.max_ms or '—'} ms[/cyan] | "
            f"Jitter: [bold]{sample.jitter_ms if sample.jitter_ms is not None else '—'} ms[/bold]\n"
            f"RTT: {_sparkline(rtts_history)}"
        )
        return Panel(text, title=f"Ping -> {target} (Ctrl+C para parar)", border_style="cyan")

    try:
        with Live(_build_live_panel(None), console=console, refresh_per_second=4) as live:
            async for sample in stream_ping(target, interval_sec=1.0, max_count=max_count):
                last_sample = sample
                rtts_history.append(sample.rtt_ms if sample.success else None)
                live.update(_build_live_panel(sample))
    except (KeyboardInterrupt, asyncio.CancelledError):
        console.print("[yellow]Ping detenido.[/yellow]")

    if last_sample is not None:
        summary = last_sample.model_dump()
        session.results["ping_summary"] = summary
        _offer_export(console, session, {"ping_summary": summary}, prefix=f"ping-{target}")


async def _action_traceroute(console: Console, session: TerminalSession) -> None:
    target = Prompt.ask("Destino MTR/Traceroute", default="1.1.1.1").strip() or "1.1.1.1"
    try:
        sanitize_target(target)
    except ValueError as exc:
        console.print(f"[red]{exc}[/red]")
        return

    hops_s = Prompt.ask("Saltos máx.", default="15").strip()
    max_hops = max(1, min(30, int(hops_s))) if hops_s.isdigit() else 15

    with console.status(f"[cyan]Trazando ruta hacia {target}...[/cyan]"):
        res = await run_traceroute(target, max_hops=max_hops, probes_per_hop=2, resolve_names=True)

    dumped = res.model_dump()
    session.results["traceroute"] = dumped
    for w in res.warnings:
        console.print(f"[yellow]Aviso:[/yellow] {w}")

    tbl = Table(title=f"MTR -> {res.target} ({res.resolved_ip or 'N/D'}) · {res.total_hops} saltos", box=box.ROUNDED, expand=True)
    tbl.add_column("#", justify="right", width=3)
    tbl.add_column("IP", style="bold cyan", no_wrap=True)
    tbl.add_column("Hostname / L2")
    tbl.add_column("Pérd.", justify="right", width=7)
    tbl.add_column("Media", justify="right", width=10)
    tbl.add_column("Jitter", justify="right", width=10)
    for h in res.hops:
        lc = "red" if h.loss_pct >= 50 else ("yellow" if h.loss_pct > 0 else "green")
        ident = " · ".join(x for x in (h.hostname, h.mac, h.vendor) if x) or "—"
        tbl.add_row(
            str(h.hop),
            h.ip or "* * *",
            ident,
            f"[{lc}]{h.loss_pct}%[/{lc}]",
            f"{h.avg_ms} ms" if h.avg_ms is not None else "*",
            f"{h.jitter_ms} ms" if h.jitter_ms is not None else "—",
        )
    console.print(tbl)
    _offer_export(console, session, {"traceroute": dumped}, prefix=f"mtr-{target}")


async def _action_snmp_trace(console: Console, session: TerminalSession) -> None:
    nic = _get_active_nic(session)
    default_sw = session.last_switch_ip or (nic.gateway if nic else "") or ""
    seed_ip = Prompt.ask("IP switch inicial", default=default_sw).strip()
    if not seed_ip:
        return
    session.last_switch_ip = seed_ip
    target = Prompt.ask("MAC o IP a localizar", default=session.last_mac or "").strip()
    if not target:
        return
    community = Prompt.ask("Comunidad SNMPv2c", default="public").strip() or "public"
    port_s = Prompt.ask("Puerto UDP", default="161").strip()
    port = int(port_s) if port_s.isdigit() else 161

    with console.status(f"[cyan]Trazando saltos L2 desde {seed_ip}...[/cyan]"):
        res = await trace_l2_switches(SnmpTraceRequest(seed_switch_ip=seed_ip, target=target, community=community, port=port))

    dumped = res.model_dump()
    session.results["snmp_trace"] = dumped
    for w in res.warnings:
        console.print(f"[yellow]Aviso:[/yellow] {w}")

    if res.reached_endpoint_port:
        console.print(
            Panel(
                f"[bold green]LOCALIZADO ({res.total_switch_hops} salto/s L2)[/bold green]\n"
                f"MAC: [cyan]{res.target_mac}[/cyan] ({res.target_vendor or 'Desconocido'})  →  "
                f"[bold]{res.endpoint_switch}[/bold] :: [bold green]{res.endpoint_port}[/bold green]",
                border_style="green",
            )
        )

    if res.hops:
        tree = Tree(f"[bold cyan]Ruta L2 -> {res.target_mac or target}[/bold cyan]")
        node = tree
        for sh in res.hops:
            spd = _format_speed(sh.egress_speed_mbps)
            err = f" [bold red]Err {sh.egress_in_errors or 0}/{sh.egress_out_errors or 0}[/bold red]" if (sh.egress_in_errors or 0) + (sh.egress_out_errors or 0) > 0 else ""
            node = node.add(f"[bold]#{sh.hop_index} {sh.sys_name or sh.switch_ip}[/bold] ({sh.switch_ip}) → [cyan]{sh.egress_port or '—'}[/cyan] [{spd}, VLAN {sh.vlan_id or '—'}, {sh.discovery_protocol}]{err}")
        if res.reached_endpoint_port:
            node.add(f"[bold green]{res.target_mac} ({res.target_vendor or 'Endpoint'})[/bold green]")
        console.print(tree)

    _offer_export(console, session, {"snmp_trace": dumped}, prefix="snmp-l2")


async def _action_snmp_ports(console: Console, session: TerminalSession) -> None:
    nic = _get_active_nic(session)
    default_sw = session.last_switch_ip or (nic.gateway if nic else "") or ""
    switch_ip = Prompt.ask("IP del switch", default=default_sw).strip()
    if not switch_ip:
        return
    session.last_switch_ip = switch_ip
    community = Prompt.ask("Comunidad SNMPv2c", default="public").strip() or "public"
    port_s = Prompt.ask("Puerto UDP", default="161").strip()
    port = int(port_s) if port_s.isdigit() else 161

    with console.status(f"[cyan]Leyendo puertos de {switch_ip}...[/cyan]"):
        res = await inspect_switch_ports(SnmpPortsRequest(switch_ip=switch_ip, community=community, port=port))

    dumped = res.model_dump()
    session.results["snmp_ports"] = dumped
    for w in res.warnings:
        console.print(f"[yellow]Aviso:[/yellow] {w}")
    if not res.ports:
        return

    filt = Prompt.ask("Filtro: [1] Todos / [2] Solo UP / [3] Solo errores", choices=["1", "2", "3"], default="1")
    ports = [p for p in res.ports if filt == "1" or (filt == "2" and p.oper_status == "up") or (filt == "3" and (p.in_errors + p.out_errors) > 0)]

    tbl = Table(title=f"{res.sys_name or res.switch_ip} ({res.up_ports}/{res.total_ports} UP · {res.error_ports} con errores)", box=box.ROUNDED, expand=True)
    tbl.add_column("Puerto", style="bold cyan", no_wrap=True)
    tbl.add_column("Alias")
    tbl.add_column("Estado", width=7)
    tbl.add_column("Vel.", width=7)
    tbl.add_column("Err RX/TX", justify="right", width=11)
    tbl.add_column("Vecino")
    for p in ports:
        st = "[green]UP[/green]" if p.oper_status == "up" else f"[dim]{p.oper_status or '—'}[/dim]"
        errs = f"[bold red]{p.in_errors}/{p.out_errors}[/bold red]" if (p.in_errors + p.out_errors) > 0 else "[dim]0/0[/dim]"
        nb = f"{p.neighbor_name} ({p.neighbor_port or '—'})" if p.neighbor_name else "—"
        tbl.add_row(p.name, p.alias or "—", st, _format_speed(p.speed_mbps), errs, nb)
    console.print(tbl)
    _offer_export(console, session, {"snmp_ports": dumped}, prefix=f"switch-ports-{switch_ip}")


async def _action_port_scan(console: Console, session: TerminalSession) -> None:
    nic = _get_active_nic(session)
    default_ip = nic.gateway if (nic and nic.gateway) else "127.0.0.1"
    target = Prompt.ask("IP o host", default=default_ip).strip() or default_ip
    try:
        sanitize_target(target)
    except ValueError as exc:
        console.print(f"[red]{exc}[/red]")
        return

    prof = Prompt.ask("Perfil: [1] Infraestructura (17p) / [2] Comunes (30p) / [3] Personalizado", choices=["1", "2", "3"], default="1")
    profile = {"1": "infra", "2": "common", "3": "custom"}[prof]
    custom_ports = Prompt.ask("Puertos (ej: 22,80,443,8000-8010)").strip() if profile == "custom" else None

    with console.status(f"[cyan]Escaneando puertos TCP en {target}...[/cyan]"):
        res = await scan_tcp_ports(PortScanRequest(target=target, profile=profile, custom_ports=custom_ports, grab_banners=True))  # type: ignore[arg-type]

    dumped = res.model_dump()
    session.results["port_scan"] = dumped
    for w in res.warnings:
        console.print(f"[yellow]Aviso:[/yellow] {w}")

    if not res.open_ports:
        console.print(f"[dim]0 puertos abiertos de {res.scanned_count} probados ({res.duration_ms} ms).[/dim]")
        return

    tbl = Table(title=f"Puertos abiertos en {res.target} ({res.resolved_ip}) · {res.duration_ms} ms", box=box.ROUNDED, expand=True)
    tbl.add_column("Puerto", style="bold cyan", width=8)
    tbl.add_column("Servicio", style="green", width=22)
    tbl.add_column("RTT", justify="right", width=9)
    tbl.add_column("Banner / Título / TLS")
    for p in res.open_ports:
        info = " | ".join(x for x in (p.http_title, p.banner, p.tls_subject) if x) or "—"
        tbl.add_row(str(p.port), p.service, f"{p.rtt_ms} ms", info)
    console.print(tbl)
    _offer_export(console, session, {"port_scan": dumped}, prefix=f"puertos-{target}")


async def _action_dns_and_subnet(console: Console, session: TerminalSession) -> None:
    sub = Prompt.ask("Herramienta: [1] Comparador DNS / [2] Calculadora Subredes (CIDR)", choices=["1", "2"], default="1")

    if sub == "1":
        hostname = Prompt.ask("Dominio", default="cloudflare.com").strip() or "cloudflare.com"
        servers_raw = Prompt.ask("Servidores DNS", default="system, 1.1.1.1, 8.8.8.8").strip()
        servers = [s.strip() for s in servers_raw.split(",") if s.strip()]

        with console.status(f"[cyan]Probando DNS para {hostname}...[/cyan]"):
            res = await run_dns_check(DnsCheckRequest(hostname=hostname, servers=servers))

        dumped = res.model_dump()
        session.results["dns_check"] = dumped
        tbl = Table(title=f"DNS -> {res.hostname}", box=box.ROUNDED, expand=True)
        tbl.add_column("Servidor", style="bold cyan")
        tbl.add_column("Estado", width=8)
        tbl.add_column("Latencia", justify="right", width=11)
        tbl.add_column("Registros A / Error")
        for pr in res.probes:
            st = "[green]OK[/green]" if pr.success else "[red]ERR[/red]"
            ms = f"{pr.latency_ms} ms" if pr.latency_ms is not None else "—"
            tbl.add_row(pr.server, st, ms, ", ".join(pr.records) if pr.success else (pr.error or "—"))
        console.print(tbl)
        _offer_export(console, session, {"dns_check": dumped}, prefix=f"dns-{hostname}")
        return

    # Calculadora CIDR / Wildcard / División en subredes
    nic = _get_active_nic(session)
    default_cidr = f"{nic.ipv4[0]}/24" if (nic and nic.ipv4) else "192.168.10.0/24"
    cidr = Prompt.ask("Red CIDR o 'IP MÁSCARA'", default=default_cidr).strip()
    split_s = Prompt.ask("¿Dividir en subredes? Nuevo prefijo (ej: 26, Enter = no)", default="", show_default=False).strip()
    split_prefix = int(split_s.lstrip("/")) if split_s.lstrip("/").isdigit() else None

    info = calculate_subnet(cidr, split_prefix=split_prefix)
    session.results["subnet_calc"] = info

    tbl = Table(title=f"Calculadora CIDR — {info['cidr']}", box=box.ROUNDED, expand=True, show_header=False)
    tbl.add_column("Campo", style="bold cyan", width=22)
    tbl.add_column("Valor")
    tbl.add_row("Red / Prefijo", f"[bold]{info['network']}/{info['prefix']}[/bold]  ({info['scope']})")
    tbl.add_row("Broadcast", info["broadcast"])
    tbl.add_row("Máscara / Wildcard", f"{info['netmask']}   |   Wildcard (ACL/OSPF): [yellow]{info['wildcard']}[/yellow]")
    tbl.add_row("Rango útil", f"[green]{info['first_usable']}  —  {info['last_usable']}[/green]  ({info['usable_hosts']} hosts)")
    tbl.add_row("Máscara binaria", f"[dim]{info['mask_binary']}[/dim]")
    console.print(tbl)

    if info["subnets"]:
        stbl = Table(title=f"Subredes /{split_prefix} (máx. 32 mostradas)", box=box.SIMPLE_HEAVY, expand=True)
        stbl.add_column("#", width=4, justify="right")
        stbl.add_column("Subred", style="bold cyan")
        stbl.add_column("Rango utilizable")
        stbl.add_column("Broadcast", style="dim")
        for idx, sn in enumerate(info["subnets"], start=1):
            stbl.add_row(str(idx), sn["cidr"], sn["range"], sn["broadcast"])
        console.print(stbl)

    _offer_export(console, session, {"subnet_calc": info}, prefix="cidr")


async def _action_http_ssl_and_wol(console: Console, session: TerminalSession) -> None:
    sub = Prompt.ask("Herramienta: [1] Inspector HTTP / SSL-TLS / [2] Wake-on-LAN (Magic Packet)", choices=["1", "2"], default="1")

    if sub == "1":
        raw = Prompt.ask("URL o host:puerto", default="https://cloudflare.com").strip()
        with console.status(f"[cyan]Inspeccionando HTTP/TLS en {raw}...[/cyan]"):
            info = await inspect_http_tls(raw)
        session.results["http_tls"] = info

        tbl = Table(title=f"Inspector HTTP / SSL — {info['url']}", box=box.ROUNDED, expand=True, show_header=False)
        tbl.add_column("Campo", style="bold cyan", width=22)
        tbl.add_column("Valor")
        tbl.add_row("IP resuelta", info["resolved_ip"] or "—")
        st_code = info["status_code"]
        st_col = "green" if st_code and st_code < 400 else ("yellow" if st_code and st_code < 500 else "red")
        tbl.add_row("HTTP / Server", f"[{st_col}]{st_code or '—'} {info['status_text'] or ''}[/{st_col}]  |  {info['server'] or '—'}")
        if info["location"]:
            tbl.add_row("Redirección", info["location"])
        if info["http_title"]:
            tbl.add_row("Título web", info["http_title"])
        tbl.add_row(
            "Tiempos",
            f"DNS {info['dns_ms'] or '—'} ms  |  TCP {info['tcp_ms'] or '—'} ms  |  TLS {info['tls_ms'] or '—'} ms  |  TTFB {info['ttfb_ms'] or '—'} ms",
        )
        if info["tls_version"]:
            verif = "[green]Válido[/green]" if info["cert_verified"] else "[yellow]Autofirmado / No verificado[/yellow]"
            tbl.add_row("Protocolo TLS", f"{info['tls_version']} ({info['tls_cipher'] or '—'}) · {verif}")
        if info["cert_cn"] or info["cert_not_after"]:
            days = info["cert_days_left"]
            d_col = "red" if (days is not None and days < 15) else ("yellow" if (days is not None and days < 45) else "green")
            days_txt = f"[{d_col}]{days} días[/{d_col}]" if days is not None else "—"
            tbl.add_row("Certificado CN/Emisor", f"{info['cert_cn'] or '—'}  |  Emisor: {info['cert_issuer'] or '—'}")
            tbl.add_row("Caducidad SSL", f"{info['cert_not_after'] or '—'}  (restan {days_txt})")
        if info["cert_sans"]:
            tbl.add_row("SANs", ", ".join(info["cert_sans"][:6]))
        if info["error"]:
            tbl.add_row("Aviso / Error", f"[yellow]{info['error']}[/yellow]")
        console.print(tbl)
        _offer_export(console, session, {"http_tls": info}, prefix="http-ssl")
        return

    # Wake-on-LAN
    mac = Prompt.ask("MAC destino", default=session.last_mac or "").strip()
    bcast = Prompt.ask("IP Broadcast", default="255.255.255.255").strip() or "255.255.255.255"
    port_s = Prompt.ask("Puerto UDP", default="9").strip()
    port = int(port_s) if port_s.isdigit() else 9
    res = send_wake_on_lan(WolRequest(mac=mac, broadcast_ip=bcast, port=port))
    session.results["wol"] = res.model_dump()
    console.print(f"[bold {'green' if res.success else 'red'}]{res.message}[/]")
    _offer_export(console, session, {"wol": res.model_dump()}, prefix="wol")


async def _action_link_flap_monitor(console: Console, session: TerminalSession) -> None:
    """Vigila en vivo caídas de portadora, cambios de velocidad y errores RX/TX al mover el cable."""
    nic = _get_active_nic(session)
    if not nic:
        console.print("[red]No hay interfaces disponibles.[/red]")
        return

    dur_s = Prompt.ask("Segundos a monitorizar (0 = continuo hasta Ctrl+C)", default="30").strip()
    max_sec = int(dur_s) if dur_s.isdigit() else 30

    initial = snapshot_link_state(nic.name)
    if not initial:
        console.print(f"[red]No se pudo leer el estado de {nic.name}.[/red]")
        return

    prev = dict(initial)
    flaps = 0
    events: list[str] = [
        f"[{initial['timestamp']}] Inicio: {'UP' if initial['is_up'] else 'DOWN'} · {_format_speed(initial['speed_mbps'])} ({initial['duplex']}) · Err RX/TX {initial['rx_errors']}/{initial['tx_errors']}"
    ]
    start_t = time.monotonic()

    def _render_panel(cur: dict[str, Any], elapsed: float) -> Panel:
        d_rx = cur["rx_errors"] - initial["rx_errors"]
        d_tx = cur["tx_errors"] - initial["tx_errors"]
        st_str = "[bold green]UP[/bold green]" if cur["is_up"] else "[bold red]DOWN[/bold red]"
        err_col = "red" if (d_rx > 0 or d_tx > 0) else "green"
        log_lines = "\n".join(events[-8:])
        body = (
            f"Interfaz: [bold]{nic.name}[/bold] | Estado: {st_str} | Vel: [bold]{_format_speed(cur['speed_mbps'])}[/bold] ({cur['duplex']})\n"
            f"Tiempo: {elapsed:.1f}s | Flaps (caídas): [bold {'red' if flaps else 'green'}]{flaps}[/] | "
            f"Nuevos errores RX/TX: [bold {err_col}]+{d_rx} / +{d_tx}[/bold {err_col}]\n\n"
            f"[dim]Eventos recientes (mueve el latiguillo/conector para probar falsos contactos):[/dim]\n{log_lines}"
        )
        return Panel(body, title=f"Monitor Cable / Flaps — {nic.name} (Ctrl+C para parar)", border_style="red" if flaps or d_rx or d_tx else "cyan")

    cur = initial
    try:
        with Live(_render_panel(cur, 0.0), console=console, refresh_per_second=3) as live:
            while True:
                elapsed = time.monotonic() - start_t
                if max_sec > 0 and elapsed >= max_sec:
                    break
                await asyncio.sleep(0.5)
                snap = snapshot_link_state(nic.name)
                if not snap:
                    continue
                cur = snap
                ts = cur["timestamp"]
                if cur["is_up"] != prev["is_up"]:
                    if not cur["is_up"]:
                        flaps += 1
                    events.append(f"[{ts}] {'ENLACE RECUPERADO (UP)' if cur['is_up'] else 'CAIDA DE ENLACE (DOWN)!'}")
                if cur["speed_mbps"] != prev["speed_mbps"]:
                    events.append(f"[{ts}] Cambio velocidad: {_format_speed(prev['speed_mbps'])} -> {_format_speed(cur['speed_mbps'])}")
                if cur["rx_errors"] > prev["rx_errors"] or cur["tx_errors"] > prev["tx_errors"]:
                    events.append(f"[{ts}] Nuevos errores RX/TX: +{cur['rx_errors'] - prev['rx_errors']} / +{cur['tx_errors'] - prev['tx_errors']}")
                prev = cur
                live.update(_render_panel(cur, time.monotonic() - start_t))
    except (KeyboardInterrupt, asyncio.CancelledError):
        console.print("[yellow]Monitor detenido.[/yellow]")

    summary = {
        "interface": nic.name,
        "duration_sec": round(time.monotonic() - start_t, 1),
        "flaps": flaps,
        "delta_rx_errors": cur["rx_errors"] - initial["rx_errors"],
        "delta_tx_errors": cur["tx_errors"] - initial["tx_errors"],
        "events": events,
    }
    session.results["link_flap"] = summary
    _offer_export(console, session, {"link_flap": summary}, prefix=f"cable-flap-{nic.name}")


# ---------------------------------------------------------------------------
# Utilidades de sesión: Cambiar NIC, Complementos y Exportar
# ---------------------------------------------------------------------------

def _action_switch_interface(console: Console, session: TerminalSession) -> None:
    nics = list_interfaces()
    if not nics:
        console.print("[red]No se detectaron interfaces.[/red]")
        return

    tbl = Table(title="Configuración [C] — Interfaces de red", box=box.ROUNDED, expand=True)
    tbl.add_column("#", style="bold yellow", width=4, justify="center")
    tbl.add_column("Interfaz", style="bold cyan")
    tbl.add_column("Tipo", width=8)
    tbl.add_column("Estado", width=6)
    tbl.add_column("Vel.", width=6)
    tbl.add_column("IPv4")
    for idx, n in enumerate(nics, start=1):
        mark = " *" if n.name == session.selected_interface else ""
        kind = _nic_kind_label(n)
        kind_col = "yellow" if n.is_wireless else ("dim" if n.is_virtual_guess else "green")
        tbl.add_row(
            str(idx),
            f"{n.name}{mark}",
            f"[{kind_col}]{kind}[/{kind_col}]",
            "[green]UP[/green]" if n.is_up else "[dim]DOWN[/dim]",
            _format_speed(n.speed_mbps),
            n.ipv4[0] if n.ipv4 else "—",
        )
    console.print(tbl)

    wired_state = "[green]Sí[/green]" if session.show_wired_on_wifi else "[yellow]No (ocultas)[/yellow]"
    console.print(f"[dim]Opciones de cable visibles en Wi-Fi:[/dim] {wired_state}  [dim](pulsa 'm' para cambiar)[/dim]")

    sel = Prompt.ask("Nº interfaz, 'm' cambiar filtro cable, Enter volver", default="").strip().lower()
    if sel == "m":
        session.show_wired_on_wifi = not session.show_wired_on_wifi
        msg = "Ahora se mostrarán todas las opciones incluso en Wi-Fi." if session.show_wired_on_wifi else "Opciones de cable (2, 3, 13) ocultas automáticamente en Wi-Fi."
        console.print(f"[cyan]{msg}[/cyan]")
    elif sel.isdigit() and 1 <= int(sel) <= len(nics):
        picked = nics[int(sel) - 1]
        session.selected_interface = picked.name
        mode_note = " (modo Wi-Fi: opciones de cable ocultas)" if _hide_wired_options(picked, session) else ""
        console.print(f"[green]Interfaz activa:[/green] [bold]{picked.name}[/bold] [{_nic_kind_label(picked)}]{mode_note}")


def _action_export_session(console: Console, session: TerminalSession) -> None:
    if not session.results:
        console.print("[yellow]Aún no has ejecutado ninguna prueba en esta sesión.[/yellow]")
        return
    fmt_ans = Prompt.ask("Formato: [1] Markdown (.md) / [2] Texto (.txt)", choices=["1", "2"], default="1")
    fmt = "txt" if fmt_ans == "2" else "md"
    custom = Prompt.ask(f"Ruta destino (Enter = automático .{fmt})", default="", show_default=False).strip()
    try:
        saved = save_report_file(session.build_payload(), fmt=fmt, output_path=custom or None, prefix="informe-sesion-the-other-side")  # type: ignore[arg-type]
        console.print(f"[bold green]Guardado en:[/bold green] {saved}")
    except Exception as exc:
        console.print(f"[bold red]Error:[/bold red] {exc}")


async def _action_addons_center(console: Console, session: TerminalSession) -> None:
    """Centro de descargas de complementos y bases offline bajo demanda."""
    from the_other_side.services.addons import (
        check_latest_github_release,
        download_and_launch_npcap,
        download_release_asset,
        get_addons_status,
        sync_iana_ports_database,
    )

    while True:
        st = get_addons_status()
        is_win = st["os_name"].lower() == "windows"
        is_lin = st["os_name"].lower() == "linux"

        tbl = Table(title="Centro de Descargas y Complementos", box=box.ROUNDED, border_style="cyan", expand=True)
        tbl.add_column("#", style="bold yellow", width=4, justify="center")
        tbl.add_column("Complemento", style="bold", width=28)
        tbl.add_column("Estado")

        oui_st = f"[green]Completa ({st['oui_cached_count']} caché)[/green]" if st["oui_cached_count"] > 500 else f"[yellow]Básica ({st['oui_builtin_count']})[/yellow]"
        iana_st = f"[green]{st['iana_ports_count']} puertos[/green]" if st["iana_ports_count"] > 0 else "[yellow]Básica (35)[/yellow]"
        tbl.add_row("1", "Base IEEE OUI (MACs offline)", oui_st)
        tbl.add_row("2", "Catálogo puertos TCP (IANA)", iana_st)
        if is_win:
            tbl.add_row("3", "Driver Npcap (LLDP/CDP)", "[green]Instalado[/green]" if st["npcap_installed"] else "[red]No instalado[/red]")
        elif is_lin:
            tbl.add_row("3", "Utilidades Linux (ethtool)", "[green]OK[/green]" if st["ethtool_installed"] else "[red]Falta ethtool[/red]")
        else:
            tbl.add_row("3", "Driver L2 del sistema", "[dim]N/A[/dim]")
        tbl.add_row("4", "Comprobar actualización (.exe)", f"[cyan]v{__version__}[/cyan]")
        tbl.add_row("0", "Volver", "")

        console.print()
        console.print(tbl)
        choice = Prompt.ask("Complemento", choices=["0", "1", "2", "3", "4"], default="0")
        if choice == "0":
            break
        elif choice == "1":
            with console.status("[cyan]Descargando IEEE OUI...[/cyan]"):
                try:
                    info = await mac_oui_service.sync_ieee_oui_database()
                    console.print(f"[bold green]OK:[/bold green] {info['imported']} fabricantes guardados offline.")
                except Exception as exc:
                    console.print(f"[bold red]Error:[/bold red] {exc}")
        elif choice == "2":
            with console.status("[cyan]Descargando puertos IANA...[/cyan]"):
                try:
                    info = await sync_iana_ports_database()
                    console.print(f"[bold green]OK:[/bold green] {info['imported']} puertos guardados offline.")
                except Exception as exc:
                    console.print(f"[bold red]Error:[/bold red] {exc}")
        elif choice == "3":
            if is_win:
                with console.status("[cyan]Descargando Npcap desde npcap.com...[/cyan]"):
                    try:
                        dl = await download_and_launch_npcap(launch=True)
                        console.print(f"[{'green' if dl['downloaded'] else 'yellow'}]{dl['message']}[/]")
                    except Exception as exc:
                        console.print(f"[bold red]Error:[/bold red] {exc}")
            elif is_lin:
                console.print("[cyan]Instala con:[/cyan] [bold]sudo apt update && sudo apt install -y ethtool lldpd[/bold]")
        elif choice == "4":
            with console.status("[cyan]Consultando GitHub Releases...[/cyan]"):
                try:
                    rel = await check_latest_github_release()
                except Exception as exc:
                    console.print(f"[bold red]Error:[/bold red] {exc}")
                    continue
            console.print(f"Instalada: [bold]{rel['current_version']}[/bold] | Última: [bold green]{rel['latest_tag'] or 'N/D'}[/bold green] ({rel['release_url']})")
            if rel.get("asset_url") and rel.get("asset_name"):
                mb = f"{rel['asset_size'] / (1024 * 1024):.1f} MB" if rel.get("asset_size") else ""
                ans = Prompt.ask(f"¿Descargar {rel['asset_name']} ({mb}) aquí? (s/n)", default="n").strip().lower()
                if ans in ("s", "si", "sí", "y", "yes"):
                    with console.status(f"[cyan]Descargando {rel['asset_name']}...[/cyan]"):
                        saved = await download_release_asset(rel["asset_url"], rel["asset_name"])
                    console.print(f"[bold green]Descargado en:[/bold green] {saved}")


# ---------------------------------------------------------------------------
# Submenú [S] Ciber / Auditoría defensiva
# ---------------------------------------------------------------------------

_CYBER_HELP: dict[str, tuple[str, str]] = {
    "1": (
        "Auditoría de exposición de un equipo",
        "Analiza 22 puertos de riesgo/gestión (Telnet, FTP, SMB, RDP, VNC, Docker 2375, Redis, MongoDB, SQL, HTTP plano, LDAP, Winbox...), comprueba si SSH anuncia protocolo legacy SSH-1.x y prueba comunidades SNMPv2c por defecto ('public'/'private'). Clasifica cada hallazgo con recomendación de bastionado.",
    ),
    "2": (
        "Auditoría de exposición en red local (/24)",
        "Despierta vecinos ARP en la subred indicada (o lista de IPs separadas por coma) y audita en paralelo los 15 puertos críticos + SNMP por defecto. Muestra una matriz ordenada de mayor a menor riesgo con fabricante MAC.",
    ),
    "3": (
        "Comprobar SNMP por defecto (public/private)",
        "Consulta de forma no intrusiva (solo lectura sysName/sysDescr) una lista de switches o routers para detectar si siguen activas las comunidades 'public' (ALTO) o 'private' (CRITICO).",
    ),
}

_SEV_STYLE = {
    "CRITICO": "bold red",
    "ALTO": "red",
    "MEDIO": "yellow",
    "BAJO": "cyan",
    "INFO": "dim",
    "LIMPIO": "bold green",
    "ERROR": "bold red",
}


async def _action_cyber_menu(console: Console, session: TerminalSession) -> None:
    """Submenú defensivo de ciberseguridad: exposición de servicios, red local y SNMP por defecto."""
    while True:
        grid = Table.grid(expand=True, padding=(0, 2))
        grid.add_column()
        grid.add_row("[bold yellow]\\[1][/bold yellow] Auditoría de un equipo (puertos riesgo, SSHv1, SNMP)")
        grid.add_row("[bold yellow]\\[2][/bold yellow] Auditoría de exposición en red local (/24 o IPs)")
        grid.add_row("[bold yellow]\\[3][/bold yellow] Comprobar SNMP por defecto (public / private)")
        grid.add_row("[dim]Uso defensivo exclusivo en redes propias o con autorización.[/dim]")

        console.print()
        console.print(
            Panel(
                grid,
                title="[bold magenta]Ciber / Auditoría Defensiva[/bold magenta]",
                subtitle="[bold green]\\[?][/bold green] Ayuda(1?)  [bold red]\\[0][/bold red] Volver",
                border_style="magenta",
                box=box.ROUNDED,
                padding=(0, 1),
            )
        )

        raw = Prompt.ask("Ciber (1-3, 1? ayuda, 0 volver)", default="0")
        opt, is_help = parse_menu_input(raw)
        if is_help:
            if opt == "?":
                for k, (title, desc) in _CYBER_HELP.items():
                    console.print(f"[bold yellow]\\[{k}][/bold yellow] [bold]{title}[/bold]: {desc}")
            elif opt in _CYBER_HELP:
                title, desc = _CYBER_HELP[opt]
                console.print(Panel(desc, title=f"Ayuda Ciber — [{opt}] {title}", border_style="green", box=box.ROUNDED))
            else:
                console.print("[yellow]Usa 1?, 2?, 3? o ? para ayuda del submenú Ciber.[/yellow]")
            continue

        if opt == "0":
            break

        if opt == "1":
            nic = _get_active_nic(session)
            default_target = session.last_switch_ip or (nic.gateway if nic and nic.gateway else "127.0.0.1")
            target = Prompt.ask("IP o host a auditar", default=default_target).strip()
            if not target:
                continue
            chk_snmp = Prompt.ask("¿Comprobar también SNMP por defecto (public/private)? (s/n)", default="s").strip().lower() in ("s", "si", "sí", "y", "yes")

            with console.status(f"[magenta]Auditando exposición en {target}...[/magenta]"):
                res = await audit_host_exposure(target, check_snmp_defaults=chk_snmp)

            if res["warnings"]:
                for w in res["warnings"]:
                    console.print(f"[bold red]{w}[/bold red]")
                continue

            risk = res["overall_risk"]
            r_col = _SEV_STYLE.get(risk, "white")
            cnt = res["counts"]
            summary_txt = (
                f"[bold]Destino:[/bold] {res['target']} ({res['resolved_ip']}"
                f"{' · ' + res['hostname'] if res.get('hostname') else ''})  |  "
                f"[bold]Riesgo:[/bold] [{r_col}]{risk}[/{r_col}] ({res['risk_score']}/100)  |  "
                f"[dim]{res['duration_ms']} ms[/dim]\n"
                f"[bold red]CRITICO: {cnt['CRITICO']}[/bold red]  ·  "
                f"[red]ALTO: {cnt['ALTO']}[/red]  ·  "
                f"[yellow]MEDIO: {cnt['MEDIO']}[/yellow]  ·  "
                f"[cyan]BAJO: {cnt['BAJO']}[/cyan]  ·  "
                f"[dim]INFO: {cnt['INFO']}[/dim]"
            )
            console.print(Panel(summary_txt, title="Resultado Auditoría de Equipo", border_style=r_col.replace("bold ", ""), box=box.ROUNDED))

            if res["findings"]:
                tbl = Table(box=box.ROUNDED, expand=True)
                tbl.add_column("Puerto", style="bold cyan", width=9)
                tbl.add_column("Servicio", style="bold", width=18)
                tbl.add_column("Sev.", width=8)
                tbl.add_column("Evidencia y recomendación defensiva")
                for f in res["findings"]:
                    sc = _SEV_STYLE.get(f["severity"], "white")
                    detail = f"{f['reason']}"
                    if f.get("evidence"):
                        detail = f"[dim]{f['evidence']}[/dim]\n{detail}"
                    detail += f"\n[green]-> {f['remediation']}[/green]"
                    tbl.add_row(
                        f"{f['port']}/{f['protocol'].lower()}",
                        f["service"],
                        f"[{sc}]{f['severity']}[/{sc}]",
                        detail,
                    )
                console.print(tbl)
            else:
                console.print("[bold green]Sin hallazgos: no se detectaron puertos de riesgo ni SNMP por defecto.[/bold green]")

            session.results["security_host_audit"] = res
            _offer_export(console, session, {"security_host_audit": res}, prefix=f"ciber-host-{sanitize_target(target)}")

        elif opt == "2":
            nic = _get_active_nic(session)
            default_scope = "192.168.1.0/24"
            if nic and nic.ipv4:
                octets = nic.ipv4[0].split(".")
                if len(octets) == 4:
                    default_scope = f"{octets[0]}.{octets[1]}.{octets[2]}.0/24"
            scope = Prompt.ask("Subred CIDR (/24) o IPs separadas por coma", default=default_scope).strip()
            if not scope:
                continue
            chk_snmp = Prompt.ask("¿Comprobar SNMP public/private en cada equipo? (s/n)", default="s").strip().lower() in ("s", "si", "sí", "y", "yes")

            with console.status(f"[magenta]Auditando exposición en {scope}...[/magenta]"):
                res = await audit_lan_exposure(scope, interface=nic.name if nic else None, check_snmp_defaults=chk_snmp)

            cnt = res["counts"]
            console.print(
                Panel(
                    f"[bold]Ámbito:[/bold] {res['scope']}  |  [bold]Analizados:[/bold] {res['hosts_checked']}  |  "
                    f"[bold]Con hallazgos:[/bold] {res['hosts_with_findings']}  |  [dim]{res['duration_ms']} ms[/dim]\n"
                    f"[bold red]CRITICO: {cnt['CRITICO']}[/bold red]  ·  [red]ALTO: {cnt['ALTO']}[/red]  ·  "
                    f"[yellow]MEDIO: {cnt['MEDIO']}[/yellow]  ·  [cyan]BAJO: {cnt['BAJO']}[/cyan]",
                    title="Auditoría de Exposición LAN",
                    border_style="red" if cnt["CRITICO"] or cnt["ALTO"] else "green",
                    box=box.ROUNDED,
                )
            )
            for w in res.get("warnings") or []:
                console.print(f"[yellow]Aviso: {w}[/yellow]")

            if res["hosts"]:
                tbl = Table(box=box.ROUNDED, expand=True)
                tbl.add_column("IP", style="bold cyan", width=15, no_wrap=True)
                tbl.add_column("Riesgo", width=8, no_wrap=True)
                tbl.add_column("Fabricante", max_width=24, overflow="ellipsis", no_wrap=True)
                tbl.add_column("Servicios expuestos")
                for h in res["hosts"]:
                    rc = _SEV_STYLE.get(h["overall_risk"], "white")
                    svcs = ", ".join(
                        f"{f['service']}({f['port']}/{f['protocol'].lower()})"
                        for f in h["findings"][:6]
                    )
                    tbl.add_row(
                        h.get("resolved_ip") or h["target"],
                        f"[{rc}]{h['overall_risk']}[/{rc}]",
                        h.get("vendor") or "—",
                        svcs,
                    )
                console.print(tbl)
            else:
                console.print("[bold green]Ningún equipo analizado expuso servicios de riesgo.[/bold green]")

            session.results["security_lan_audit"] = res
            _offer_export(console, session, {"security_lan_audit": res}, prefix="ciber-lan")

        elif opt == "3":
            nic = _get_active_nic(session)
            default_hosts = session.last_switch_ip or (nic.gateway if nic and nic.gateway else "192.168.1.1")
            raw_hosts = Prompt.ask("IPs de switches/routers (separadas por coma)", default=default_hosts).strip()
            hosts = [h.strip() for h in raw_hosts.split(",") if h.strip()]
            if not hosts:
                continue

            with console.status(f"[magenta]Probando comunidades SNMP por defecto en {len(hosts)} equipo(s)...[/magenta]"):
                res = await audit_snmp_defaults_batch(hosts)

            console.print(
                f"[bold]Comprobados:[/bold] {res['checked_count']}  |  "
                f"[bold]Vulnerables:[/bold] [{'bold red' if res['vulnerable_count'] else 'bold green'}]{res['vulnerable_count']}[/]  |  "
                f"[dim]{res['duration_ms']} ms[/dim]"
            )
            if res["hits"]:
                tbl = Table(title="Equipos con SNMP por defecto activo", box=box.ROUNDED, expand=True)
                tbl.add_column("Equipo", style="bold cyan", width=15)
                tbl.add_column("Comunidad", style="bold", width=10)
                tbl.add_column("Sev.", width=8)
                tbl.add_column("Identificación / Recomendación")
                for hit in res["hits"]:
                    sc = _SEV_STYLE.get(hit["severity"], "white")
                    ident = " · ".join(x for x in (hit.get("sys_name"), hit.get("sys_descr")) if x) or "—"
                    tbl.add_row(
                        hit["host"],
                        hit["community"],
                        f"[{sc}]{hit['severity']}[/{sc}]",
                        f"{ident[:80]}\n[green]-> {hit['remediation']}[/green]",
                    )
                console.print(tbl)
            else:
                console.print("[bold green]OK: ningún equipo respondió a 'public' ni 'private'.[/bold green]")

            session.results["security_snmp_audit"] = res
            _offer_export(console, session, {"security_snmp_audit": res}, prefix="ciber-snmp")

        else:
            console.print("[yellow]Opción no reconocida. Usa 1, 2, 3, '?' o 0 para volver.[/yellow]")


# ---------------------------------------------------------------------------
# [14] Wi-Fi y Path-MTU  |  [15] Mapa de Topología
# ---------------------------------------------------------------------------

async def _action_wifi_and_mtu(console: Console, session: TerminalSession) -> None:
    """Submenú rápido: Analizador Wi-Fi (canales/señal/seguridad) o Path-MTU (VPN/fragmentación)."""
    mode = Prompt.ask(
        "[1] Analizador Wi-Fi (canales/señal/seguridad)  /  [2] Path-MTU (VPN/fragmentación)",
        choices=["1", "2"],
        default="1",
    )

    if mode == "1":
        with console.status("[cyan]Escaneando redes Wi-Fi cercanas...[/cyan]"):
            res = await scan_wifi_networks()

        for w in res.get("warnings") or []:
            console.print(f"[yellow]{w}[/yellow]")

        wsum = res["summary"]
        ch24_str = ", ".join(f"ch{k}:{v}" for k, v in (wsum.get("channels_24") or {}).items()) or "—"
        ch5_str = ", ".join(f"ch{k}:{v}" for k, v in (wsum.get("channels_5") or {}).items()) or "—"
        insec_col = "bold red" if wsum.get("insecure_count") else "green"

        panel_body = (
            f"[bold]APs detectados:[/bold] {wsum['total_aps']} ({wsum['unique_ssids']} SSIDs)  |  "
            f"[bold]Más saturado:[/bold] {wsum.get('busiest_channel') or '—'}  |  "
            f"[bold]Rec. 2.4 GHz:[/bold] [bold green]ch{wsum['recommended_24_channel']}[/bold green]\n"
            if wsum.get("recommended_24_channel")
            else f"[bold]APs detectados:[/bold] {wsum['total_aps']} ({wsum['unique_ssids']} SSIDs)  |  "
            f"[bold]Más saturado:[/bold] {wsum.get('busiest_channel') or '—'}\n"
        )
        panel_body += (
            f"[dim]Canales 2.4G:[/dim] {ch24_str}   [dim]Canales 5G:[/dim] {ch5_str}\n"
            f"[bold]Redes abiertas/legacy:[/bold] [{insec_col}]{wsum.get('insecure_count', 0)}[/{insec_col}]  |  "
            f"[dim]Fuente: {res['source']} ({res['duration_ms']} ms)[/dim]"
        )
        console.print(Panel(panel_body, title="Analizador Wi-Fi", border_style="cyan", box=box.ROUNDED))

        if res["networks"]:
            sec_colors = {"OPTIMO": "bold green", "OK": "cyan", "MEDIO": "yellow", "CRITICO": "bold red"}
            tbl = Table(box=box.ROUNDED, expand=True)
            tbl.add_column("SSID", style="bold", width=20)
            tbl.add_column("BSSID / Fabr.", width=20)
            tbl.add_column("Banda/Ch", width=11)
            tbl.add_column("Señal", width=12)
            tbl.add_column("Seguridad")
            for net in res["networks"][:30]:
                sc = sec_colors.get(net["security_level"], "white")
                sig_col = "green" if net["signal_pct"] >= 70 else ("yellow" if net["signal_pct"] >= 40 else "red")
                ssid_txt = f"[bold green]*[/bold green] {net['ssid']}" if net.get("in_use") else net["ssid"]
                bssid_txt = f"{net['bssid']}\n[dim]{net['vendor'][:19]}[/dim]"
                tbl.add_row(
                    ssid_txt[:22],
                    bssid_txt,
                    f"{net['band']}\nch{net['channel'] or '—'}",
                    f"[{sig_col}]{net['signal_dbm']} dBm\n({net['signal_pct']}%)[/{sig_col}]",
                    f"[{sc}]{net['security_level']}[/{sc}]\n[dim]{net['security'][:20]}[/dim]",
                )
            console.print(tbl)

        session.results["wifi_scan"] = res
        _offer_export(console, session, {"wifi_scan": res}, prefix="wifi-scan")
        return

    # Subopción 2: Path-MTU Discovery
    nic = _get_active_nic(session)
    default_target = "1.1.1.1" if (nic and nic.gateway) else "127.0.0.1"
    target = Prompt.ask("IP o host destino para medir Path-MTU", default=default_target).strip()
    if not target:
        return
    mtu_mode = Prompt.ask("Límite superior: [1] Estándar (1500 B) / [2] Jumbo Frames (9000 B)", choices=["1", "2"], default="1")
    max_mtu = 9000 if mtu_mode == "2" else 1500

    with console.status(f"[cyan]Midiendo Path-MTU (bit DF) hacia {target}...[/cyan]"):
        res = await discover_path_mtu(target, max_mtu=max_mtu)

    st = res["status"]
    col = "green" if st == "ok" else ("yellow" if st == "warn" else "red")
    if res.get("path_mtu"):
        body = (
            f"[bold]Destino:[/bold] {res['target']} ({res['resolved_ip']})  |  "
            f"[bold]Path-MTU:[/bold] [bold {col}]{res['path_mtu']} bytes[/bold {col}]  |  "
            f"[bold]Payload máx.:[/bold] {res['max_payload']} B\n"
            f"[bold]TCP MSS recomendado:[/bold] [cyan]{res['recommended_mss']} bytes[/cyan]  |  "
            f"[dim]{len(res['probes'])} sondas en {res['duration_ms']} ms[/dim]\n"
            f"[bold]Diagnóstico:[/bold] {res['diagnosis']}"
        )
    else:
        body = f"[bold red]{res['diagnosis']}[/bold red]"
    console.print(Panel(body, title="Descubrimiento Path-MTU", border_style=col, box=box.ROUNDED))

    if res["probes"]:
        tbl = Table(title="Sondas DF (búsqueda binaria)", box=box.SIMPLE_HEAVY, expand=True)
        tbl.add_column("#", width=4, justify="right")
        tbl.add_column("Payload", width=10, justify="right")
        tbl.add_column("MTU", width=10, justify="right")
        tbl.add_column("Estado", width=16)
        tbl.add_column("RTT", width=10, justify="right")
        for idx, p in enumerate(res["probes"], start=1):
            st_lbl = "[green]OK[/green]" if p["ok"] else f"[red]{p['reason']}[/red]"
            rtt = f"{p['rtt_ms']} ms" if p.get("rtt_ms") is not None else "—"
            tbl.add_row(str(idx), f"{p['payload']} B", f"{p['mtu']} B", st_lbl, rtt)
        console.print(tbl)

    session.results["path_mtu"] = res
    _offer_export(console, session, {"path_mtu": res}, prefix=f"path-mtu-{sanitize_target(target)}")


def _read_pager_key() -> str:
    """Lee una única tecla sin pulsar Enter en TTY (Windows msvcrt / Linux termios); fallback seguro en pipe."""
    try:
        if not sys.stdin.isatty():
            line = sys.stdin.readline()
            if line == "":
                return "q"
            if line.startswith(" "):
                return " "
            ch = line.strip().lower()[:1]
            return ch if ch else "\n"

        if platform.system().lower() == "windows":
            import msvcrt

            ch = msvcrt.getwch()
            if ch in ("\x00", "\xe0"):
                msvcrt.getwch()  # descartar segunda tecla de flechas/especiales
                return " "
            return ch

        import termios
        import tty

        fd = sys.stdin.fileno()
        old_settings = termios.tcgetattr(fd)
        try:
            tty.setraw(fd)
            return sys.stdin.read(1)
        finally:
            termios.tcsetattr(fd, termios.TCSADRAIN, old_settings)
    except Exception:
        return "a"


def _print_paginated_ascii(
    console: Console,
    text: str,
    title: str,
    subtitle: str = "",
    page_size: int = 16,
) -> None:
    """Muestra texto ASCII en un Panel si es corto, o paginado estilo Cisco (Espacio = más) si es largo."""
    lines = text.splitlines()
    if len(lines) <= page_size:
        console.print(
            Panel(
                Text(text),
                title=f"[bold cyan]{title}[/bold cyan]",
                subtitle=f"[dim]{subtitle}[/dim]" if subtitle else None,
                border_style="cyan",
                box=box.ROUNDED,
            )
        )
        return

    console.rule(f"[bold cyan]{title} ({len(lines)} líneas)[/bold cyan]", style="cyan")
    is_tty = sys.stdin.isatty() and sys.stdout.isatty()
    idx = 0
    step = page_size
    total = len(lines)

    while idx < total:
        end = min(total, idx + step)
        for ln in lines[idx:end]:
            console.print(Text(ln))
        idx = end
        if idx >= total:
            break

        remaining = total - idx
        prompt_plain = f"-- Quedan {remaining} líneas: [Espacio] +página | [Enter] +1 | [a] Todo | [q] Seguir --"
        if is_tty:
            console.print(Text(prompt_plain, style="bold yellow"), end="")
            sys.stdout.flush()
        else:
            console.print(Text(prompt_plain, style="bold yellow"))

        key = _read_pager_key()
        if is_tty:
            sys.stdout.write("\r" + (" " * (len(prompt_plain) + 2)) + "\r")
            sys.stdout.flush()

        kl = key.lower()
        if kl in ("q", "\x03", "\x1b"):
            console.print(f"[dim](... {remaining} líneas omitidas en pantalla; al exportar se guardan todas)[/dim]")
            break
        elif kl == "a":
            step = total
        elif key in ("\r", "\n"):
            step = 1
        else:
            # Espacio (u otra tecla) avanza una página completa
            step = page_size

    if subtitle:
        console.rule(f"[dim]{subtitle}[/dim]", style="cyan")
    else:
        console.rule(style="cyan")


async def _action_topology_map(console: Console, session: TerminalSession) -> None:
    """Genera el mapa de topología de la sesión en ASCII (terminal/.txt) y Mermaid (.md)."""
    nic = _get_active_nic(session)
    has_any = any(
        session.results.get(k)
        for k in ("neighbors", "arp_entries", "snmp_trace", "traceroute", "autotest", "wifi_scan", "mass_profile")
    )

    if not has_any and nic:
        quick = Prompt.ask(
            "Aún no hay vecinos en esta sesión. ¿Leer ARP/Gateway local rápido primero? (s/n)",
            default="s",
        ).strip().lower()
        if quick in ("s", "si", "sí", "y", "yes"):
            with console.status("[cyan]Leyendo tabla ARP y Gateway local...[/cyan]"):
                arp_res = await scan_arp_neighbors(interface=nic.name, active_scan=False, allow_online_oui=False)
                session.results["arp_entries"] = [e.model_dump() for e in arp_res.entries]

    nic_meta = (
        {
            "name": nic.name,
            "ipv4": nic.ipv4[0] if nic.ipv4 else None,
            "mac": nic.mac,
            "speed_mbps": nic.speed_mbps,
            "gateway": nic.gateway,
        }
        if nic
        else None
    )

    model = build_topology_model(session.build_payload(), nic_meta=nic_meta)
    ascii_map = render_topology_ascii(model)
    mermaid_map = render_topology_mermaid(model)

    _print_paginated_ascii(
        console=console,
        text=ascii_map,
        title="Mapa de Topología de Red (ASCII)",
        subtitle="Al exportar a .md incluye el diagrama Mermaid interactivo",
        page_size=16,
    )

    show_mmd = Prompt.ask("¿Ver también el código Mermaid en pantalla? (s/n)", default="n").strip().lower()
    if show_mmd in ("s", "si", "sí", "y", "yes"):
        console.print(Panel(Text(mermaid_map), title="Diagrama Mermaid (flowchart LR)", border_style="green", box=box.ROUNDED))

    topo_payload = {"ascii": ascii_map, "mermaid": mermaid_map, "has_rich_data": model["has_rich_data"]}
    session.results["topology"] = topo_payload
    _offer_export(console, session, {"topology": topo_payload}, prefix="topologia-red")


async def _action_mass_ip_profiler(console: Console, session: TerminalSession) -> None:
    """Perfilador masivo de IPs 360°: saca MAC, NetBIOS, PTR, SNMP, puertos, banners, tipo y riesgo en paralelo."""
    nic = _get_active_nic(session)
    default_scope = "192.168.1.0/24"
    if nic and nic.ipv4:
        octets = nic.ipv4[0].split(".")
        if len(octets) == 4:
            default_scope = f"{octets[0]}.{octets[1]}.{octets[2]}.0/24"

    console.print("[dim]Acepta CIDR (/24), rango (192.168.1.1-50), IPs pegadas separadas por coma/espacio o ruta a archivo .txt/.csv[/dim]")
    raw_targets = Prompt.ask("IPs / Subred / Rango / Archivo", default=default_scope).strip()
    if not raw_targets:
        return

    comm_raw = Prompt.ask("Comunidad SNMP lectura (Enter='public', 'no'=omitir)", default="public").strip()
    if comm_raw.lower() in ("no", "n", "none", "-"):
        communities: tuple[str, ...] = ()
    else:
        comms = [c.strip() for c in comm_raw.split(",") if c.strip()]
        if "public" not in comms:
            comms.append("public")
        communities = tuple(comms)

    with console.status("[cyan]Perfilando IPs en paralelo (ARP + NetBIOS + DNS + SNMP + 22 puertos + banners)...[/cyan]"):
        res = await profile_ips_batch(
            raw_targets=raw_targets,
            interface=nic.name if nic else None,
            snmp_communities=communities,
        )

    for w in res.get("warnings") or []:
        console.print(f"[yellow]Aviso: {w}[/yellow]")

    rc = res["risk_counts"]
    types_str = " · ".join(f"{k}: {v}" for k, v in list((res.get("type_summary") or {}).items())[:5]) or "—"
    summary_body = (
        f"[bold]Objetivos:[/bold] {res['total_targets']}  |  "
        f"[bold]Activos:[/bold] [bold green]{res['alive_count']}[/bold green]  |  "
        f"[dim]{res['duration_ms']} ms[/dim]\n"
        f"[bold]Tipos:[/bold] {types_str}\n"
        f"[bold red]CRITICO: {rc['CRITICO']}[/bold red]  ·  "
        f"[red]ALTO: {rc['ALTO']}[/red]  ·  "
        f"[yellow]MEDIO: {rc['MEDIO']}[/yellow]  ·  "
        f"[green]OK: {rc['OK']}[/green]"
    )
    console.print(Panel(summary_body, title="Perfilado Masivo de IPs (360°)", border_style="cyan", box=box.ROUNDED))

    if res["hosts"]:
        tbl = Table(box=box.ROUNDED, expand=True)
        tbl.add_column("IP / RTT", style="bold cyan", width=15, no_wrap=True)
        tbl.add_column("Riesgo", width=7, no_wrap=True)
        tbl.add_column("Tipo / Nombre", max_width=22, overflow="ellipsis")
        tbl.add_column("Fabricante / MAC", max_width=22, overflow="ellipsis")
        tbl.add_column("Puertos y detalles")

        for h in res["hosts"]:
            risk = h["risk"] if h["alive"] else "OFF"
            rcol = _SEV_STYLE.get(risk, "green" if risk == "OK" else "dim")
            rtt_s = f"{h['rtt_ms']}ms" if h.get("rtt_ms") is not None else ("OFF" if not h["alive"] else "—")
            ip_cell = f"{h['ip']}\n[dim]{rtt_s}[/dim]"

            type_cell = f"[bold]{h['device_type']}[/bold]" if h["alive"] else "[dim]Sin respuesta[/dim]"
            if h.get("name"):
                type_cell += f"\n[dim]{h['name']}[/dim]"

            fab_cell = h.get("vendor") or "—"
            if h.get("mac"):
                fab_cell += f"\n[dim]{h['mac']}[/dim]"

            p_list = ", ".join(f"{p['port']}({p['service']})" for p in (h.get("open_ports") or [])[:6])
            if h.get("snmp_community"):
                p_list = (p_list + ", " if p_list else "") + f"SNMP({h['snmp_community']})"
            det_lines = [p_list or "—"]
            if h.get("highlights"):
                det_lines.append(f"[dim]{' · '.join(h['highlights'][:2])}[/dim]")
            tbl.add_row(ip_cell, f"[{rcol}]{risk}[/{rcol}]", type_cell, fab_cell, "\n".join(det_lines))

        console.print(tbl)
    else:
        console.print("[yellow]No se detectaron equipos activos en el rango indicado.[/yellow]")

    for sn in res.get("hardening_snippets") or []:
        console.print(
            Panel(
                f"[bold]Afectados:[/bold] {sn['targets']}\n[green]{sn['commands']}[/green]",
                title=f"[yellow]Sugerencia de bastionado — {sn['title']}[/yellow]",
                border_style="yellow",
                box=box.ROUNDED,
            )
        )

    session.results["mass_profile"] = res

    # Exportación con soporte directo para Excel (.csv), Markdown (.md) y Texto (.txt)
    exp = Prompt.ask(
        "\n¿Exportar? [bold green]\\[c][/bold green] Excel (.csv) / [bold cyan]\\[m][/bold cyan] .md / [bold cyan]\\[t][/bold cyan] .txt / [dim]\\[Enter][/dim] Seguir",
        default="",
        show_default=False,
    ).strip().lower()
    if exp in ("c", "csv"):
        custom = Prompt.ask("Archivo destino (Enter = automático .csv)", default="", show_default=False).strip()
        try:
            saved = save_mass_profile_csv(res, output_path=custom or None, prefix="inventario-ips")
            console.print(f"[bold green]CSV para Excel guardado en:[/bold green] {saved}")
        except Exception as exc:
            console.print(f"[bold red]Error guardando CSV:[/bold red] {exc}")
    elif exp in ("m", "md", "t", "txt"):
        fmt = "txt" if exp in ("t", "txt") else "md"
        custom = Prompt.ask(f"Archivo destino (Enter = automático .{fmt})", default="", show_default=False).strip()
        try:
            saved = save_report_file(session.build_payload({"mass_profile": res}), fmt=fmt, output_path=custom or None, prefix="perfilado-ips")  # type: ignore[arg-type]
            console.print(f"[bold green]Informe guardado en:[/bold green] {saved}")
        except Exception as exc:
            console.print(f"[bold red]Error guardando informe:[/bold red] {exc}")


# ---------------------------------------------------------------------------
# Bucle interactivo principal
# ---------------------------------------------------------------------------

async def run_interactive_cli(console: Console | None = None) -> None:
    """Inicia la experiencia interactiva compacta en terminal (CMD / PowerShell / bash)."""
    con = console or Console()
    session = TerminalSession()
    _get_active_nic(session)

    _render_banner(con, session)

    while True:
        con.print()
        _render_main_menu(con, session)
        try:
            raw_opt = Prompt.ask("\nOpción (o ej: 3? para ayuda)", default="0")
        except (KeyboardInterrupt, EOFError):
            con.print("\n[cyan]Hasta pronto.[/cyan]")
            break

        option, is_help = parse_menu_input(raw_opt)
        active_nic = _get_active_nic(session)
        hide_wired = _hide_wired_options(active_nic, session)
        if is_help:
            _render_help(con, option, hide_wired=hide_wired)
            continue

        if hide_wired and option in WIRED_ONLY_OPTIONS:
            con.print(
                f"[yellow]La opción [{option}] es exclusiva de cable Ethernet y estás usando '{active_nic.name if active_nic else 'Wi-Fi'}'. "
                "Pulsa [bold cyan]C[/bold cyan] para cambiar a una interfaz de cable.[/yellow]"
            )
            continue

        try:
            if option == "0":
                con.print("[cyan]Cerrando The Other Side. ¡Buen trabajo en campo![/cyan]")
                break
            elif option == "1":
                await _action_autotest(con, session)
            elif option == "2":
                await _action_cable_test(con, session)
            elif option == "3":
                await _action_lldp_cdp(con, session)
            elif option == "4":
                await _action_mac_oui(con, session)
            elif option == "5":
                await _action_arp_scan(con, session)
            elif option == "6":
                await _action_ping_or_multiping(con, session)
            elif option == "7":
                await _action_traceroute(con, session)
            elif option == "8":
                await _action_snmp_trace(con, session)
            elif option == "9":
                await _action_snmp_ports(con, session)
            elif option == "10":
                await _action_port_scan(con, session)
            elif option == "11":
                await _action_dns_and_subnet(con, session)
            elif option == "12":
                await _action_http_ssl_and_wol(con, session)
            elif option == "13":
                await _action_link_flap_monitor(con, session)
            elif option == "14":
                await _action_wifi_and_mtu(con, session)
            elif option == "15":
                await _action_topology_map(con, session)
            elif option == "16":
                await _action_mass_ip_profiler(con, session)
            elif option == "s":
                await _action_cyber_menu(con, session)
            elif option == "c":
                _action_switch_interface(con, session)
            elif option == "d":
                await _action_addons_center(con, session)
            elif option == "e":
                _action_export_session(con, session)
            else:
                con.print("[yellow]Opción no reconocida. Escribe '?' para ver la ayuda.[/yellow]")
        except (KeyboardInterrupt, asyncio.CancelledError):
            con.print("\n[yellow]Cancelado. Volviendo al menú.[/yellow]")
        except Exception as exc:
            con.print(f"[bold red]Error:[/bold red] {exc}")


def start_terminal_app() -> None:
    try:
        asyncio.run(run_interactive_cli())
    except KeyboardInterrupt:
        pass
