"""Interfaz interactiva 100% en terminal (CMD / PowerShell / Linux) para The Other Side."""

from __future__ import annotations

import asyncio
import platform
import re
import socket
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
from the_other_side.services.interfaces import is_admin_user, list_interfaces, run_cable_diagnostics
from the_other_side.services.latency import run_traceroute, sanitize_target, stream_ping
from the_other_side.services.mac_oui import mac_oui_service
from the_other_side.services.port_tools import run_dns_check, scan_tcp_ports, send_wake_on_lan
from the_other_side.services.reporting import save_report_file
from the_other_side.services.snmp_l2 import inspect_switch_ports, trace_l2_switches

MAC_EXTRACT_RE = re.compile(
    r"\b(?:[0-9a-fA-F]{2}[:-]){5}[0-9a-fA-F]{2}\b|"
    r"\b(?:[0-9a-fA-F]{4}\.){2}[0-9a-fA-F]{4}\b|"
    r"\b[0-9a-fA-F]{12}\b|"
    r"\b(?:[0-9a-fA-F]{2}[:-]){2}[0-9a-fA-F]{2}\b"
)

SPARK_BLOCKS = "▁▂▃▄▅▆▇█"


@dataclass
class TerminalSession:
    """Almacena la interfaz activa y los resultados acumulados para exportar informes."""

    hostname: str = field(default_factory=socket.gethostname)
    os_name: str = field(default_factory=platform.system)
    selected_interface: str | None = None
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
        return "Sin velocidad"
    if mbps >= 1000:
        gbps = mbps / 1000
        return f"{int(gbps)} Gbps" if gbps.is_integer() else f"{gbps:.1f} Gbps"
    return f"{mbps} Mbps"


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
    nic = _get_active_nic(session)
    admin = is_admin_user()
    oui = mac_oui_service.stats()
    total_oui = oui["builtin_count"] + oui["cached_count"]

    greeting = Text()
    greeting.append("THE OTHER SIDE ", style="bold cyan")
    greeting.append(f"v{__version__}\n", style="dim")
    greeting.append(
        "Hola. Este es tu asistente de diagnóstico de red en campo desde terminal.\n",
        style="bold",
    )
    greeting.append(
        "Comprueba qué hay al otro lado del cable, consulta fabricantes por MAC, detecta cables "
        "cortados (TDR), mide latencias/saltos y traza switches por SNMP."
    )

    console.print(Panel(greeting, border_style="cyan", box=box.ROUNDED, padding=(1, 2)))

    status_tbl = Table.grid(expand=True, padding=(0, 2))
    status_tbl.add_column(style="dim", width=18)
    status_tbl.add_column()
    status_tbl.add_column(style="dim", width=18)
    status_tbl.add_column()

    priv_str = "[green]Admin / Root[/green]" if admin else "[yellow]Modo estándar[/yellow]"
    nic_desc = (
        f"[bold]{nic.name}[/bold] · {'[green]UP[/green]' if nic.is_up else '[red]DOWN[/red]'} · "
        f"{_format_speed(nic.speed_mbps)} · {nic.ipv4[0] if nic.ipv4 else 'Sin IPv4'}"
        if nic
        else "[red]No detectada[/red]"
    )
    gw_str = nic.gateway if (nic and nic.gateway) else "No detectado"

    status_tbl.add_row("Equipo / SO:", f"{session.hostname} ({session.os_name})", "Privilegios:", priv_str)
    status_tbl.add_row("Interfaz activa:", nic_desc, "Gateway / OUI:", f"{gw_str}  |  {total_oui} prefijos OUI")

    console.print(Panel(status_tbl, title="Entorno activo", border_style="bright_black", box=box.SIMPLE_HEAVY))


def _render_main_menu(console: Console, session: TerminalSession) -> None:
    menu = Table(
        title="Menú Principal — Elige una opción",
        box=box.ROUNDED,
        border_style="blue",
        show_header=True,
        header_style="bold cyan",
        expand=True,
    )
    menu.add_column("Opción", style="bold yellow", width=8, justify="center")
    menu.add_column("Herramienta", style="bold", width=36)
    menu.add_column("Qué hace", style="dim")

    menu.add_row("1", "Auto-Test 1-Clic del Punto de Red", "Capa 1 + IP/DHCP + Gateway/MAC + DNS + Salida WAN")
    menu.add_row("2", "Enlace físico y Test de Cable (TDR)", "Velocidad, dúplex, errores RX/TX y 4 pares RJ-45")
    menu.add_row("3", "Al Otro Lado del Cable (LLDP / CDP)", "Escucha pasiva: switch, puerto, VLAN, PoE e IP gestión")
    menu.add_row("4", "Consulta de MAC / Fabricante (OUI)", "1 MAC o lote (online + caché offline + sincronizar IEEE)")
    menu.add_row("5", "Descubrir equipos en red (ARP)", "Tabla ARP pasiva o escaneo activo de la subred local")
    menu.add_row("6", "Monitor de Ping continuo", "Latencia en vivo, jitter, pérdida y gráfica en terminal")
    menu.add_row("7", "Traceroute / MTR (Saltos L3)", "Saltos hasta un destino, tiempos, pérdida y MAC local")
    menu.add_row("8", "Saltos L2 entre Switches (SNMP)", "Sigue una MAC/IP entre switches hasta el puerto exacto")
    menu.add_row("9", "Inspector de Puertos de Switch (SNMP)", "Lista todos los puertos, ifAlias, errores y vecinos")
    menu.add_row("10", "Puertos TCP, DNS y Wake-on-LAN", "Escáner TCP + banners/TLS, comparador DNS y Magic Packet")
    menu.add_section()
    menu.add_row("C", "Cambiar interfaz de red activa", f"Actual: {session.selected_interface or 'N/D'}")
    menu.add_row("D", "Descargar complementos y bases offline", "Base IEEE MACs, Npcap (Windows) / ethtool, puertos IANA, actualizar")
    menu.add_row("E", "Exportar informe completo de sesión", f"Guardar resultados acumulados ({len(session.results)} bloque/s) en .md o .txt")
    menu.add_row("0", "Salir", "Cerrar The Other Side")

    console.print(menu)


def _offer_export(console: Console, session: TerminalSession, single_payload: dict[str, Any], prefix: str) -> None:
    """Ofrece al usuario exportar el resultado recién obtenido a .md o .txt."""
    choice = Prompt.ask(
        "\n¿Exportar este resultado? [bold cyan]\\[m][/bold cyan] Markdown (.md) / [bold cyan]\\[t][/bold cyan] Texto (.txt) / [dim]\\[Enter][/dim] Continuar",
        default="",
        show_default=False,
    ).strip().lower()

    if choice not in ("m", "md", "t", "txt"):
        return

    fmt = "txt" if choice in ("t", "txt") else "md"
    custom = Prompt.ask(
        f"Ruta o nombre del archivo (Enter para automático .{fmt})",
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
        console.print(f"[bold green]Informe guardado correctamente en:[/bold green] {saved}")
    except Exception as exc:
        console.print(f"[bold red]No se pudo guardar el informe:[/bold red] {exc}")


# ---------------------------------------------------------------------------
# Acciones de cada opción del menú
# ---------------------------------------------------------------------------

async def _action_autotest(console: Console, session: TerminalSession) -> None:
    nic = _get_active_nic(session)
    if not nic:
        console.print("[red]No hay interfaces de red disponibles.[/red]")
        return

    domain = Prompt.ask("Dominio de prueba DNS", default="cloudflare.com").strip() or "cloudflare.com"
    with console.status(f"[cyan]Ejecutando Auto-Test integral en {nic.name}...[/cyan]"):
        res = await run_port_autotest(nic.name, dns_test_domain=domain, check_public_ip=True)

    session.results["autotest"] = res.model_dump()

    color_map = {"pass": "green", "warn": "yellow", "fail": "red", "skip": "dim"}
    overall_color = color_map.get(res.overall_status, "white")
    console.print(
        Panel(
            f"[bold {overall_color}]RESULTADO GLOBAL: {res.overall_status.upper()}[/bold {overall_color}]  "
            f"({res.duration_ms} ms)  |  IPv4: {res.ipv4 or '—'}  |  GW: {res.gateway_ip or '—'}  |  "
            f"DHCP: {res.dhcp_server or 'N/D'}  |  WAN: {res.public_ip or 'N/D'}",
            title=f"Auto-Test — {res.interface}",
            border_style=overall_color,
        )
    )

    tbl = Table(box=box.SIMPLE_HEAVY, expand=True)
    tbl.add_column("Prueba", style="bold")
    tbl.add_column("Estado", width=10, justify="center")
    tbl.add_column("Latencia", width=12, justify="right")
    tbl.add_column("Resumen")

    for st in res.steps:
        c = color_map.get(st.status, "white")
        ms = f"{st.latency_ms} ms" if st.latency_ms is not None else "—"
        tbl.add_row(st.name, f"[bold {c}]{st.status.upper()}[/bold {c}]", ms, st.summary)

    console.print(tbl)
    _offer_export(console, session, {"autotest": res.model_dump()}, prefix="autotest")


async def _action_cable_test(console: Console, session: TerminalSession) -> None:
    nic = _get_active_nic(session)
    if not nic:
        console.print("[red]No hay interfaces de red disponibles.[/red]")
        return

    with console.status(f"[cyan]Analizando enlace físico y test TDR en {nic.name}...[/cyan]"):
        res = await run_cable_diagnostics(nic.name, run_tdr=True)

    session.results["cable"] = res.model_dump()

    st_color = {"ok": "green", "degraded": "yellow", "fault": "red", "disconnected": "red"}.get(res.overall_status, "white")
    console.print(
        Panel(
            f"Interfaz: [bold]{res.interface}[/bold] ({res.os_name})  |  "
            f"Enlace: {'[green]UP[/green]' if res.link_detected else '[red]DOWN[/red]'}  |  "
            f"Velocidad: [bold]{_format_speed(res.speed_mbps)}[/bold] ({res.duplex})  |  "
            f"Errores RX/TX: {res.rx_errors}/{res.tx_errors}\n"
            f"Estado global: [bold {st_color}]{res.overall_status.upper()}[/bold {st_color}]  |  "
            f"Fuente TDR: {res.tdr_source}",
            title="Diagnóstico Físico de Cable (RJ-45 / TDR)",
            border_style=st_color,
        )
    )

    if res.tdr_message:
        console.print(f"[yellow]Nota TDR:[/yellow] {res.tdr_message}")

    # Mapa visual en terminal de los 4 pares T568B
    tbl = Table(title="Mapa de los 4 pares trenzados RJ-45 (T568B)", box=box.ROUNDED, expand=True)
    tbl.add_column("Par", style="bold", no_wrap=True)
    tbl.add_column("Pines", justify="center", width=7)
    tbl.add_column("Cableado visual", width=29, no_wrap=True)
    tbl.add_column("Estado")
    tbl.add_column("Distancia fallo", justify="right", width=15)

    for p in res.pairs:
        if p.status == "ok":
            wire = "[green]NIC ═══════════════ EXTREMO[/green]"
            st_txt = f"[green]{p.status_label}[/green]"
        elif p.status in ("open", "short_same_pair", "short_cross_pair"):
            wire = "[red]NIC ══════ X · · · EXTREMO[/red]"
            st_txt = f"[bold red]{p.status_label}[/bold red]"
        elif p.status == "abnormal":
            wire = "[yellow]NIC ══════ ! ══════ EXTREMO[/yellow]"
            st_txt = f"[yellow]{p.status_label}[/yellow]"
        else:
            wire = "[dim]NIC - - - - - - - - EXTREMO[/dim]"
            st_txt = f"[dim]{p.status_label}[/dim]"
        dist = f"[bold red]{p.fault_length_m:.1f} m[/bold red]" if p.fault_length_m is not None else "—"
        tbl.add_row(p.pair, p.pins, wire, st_txt, dist)

    console.print(tbl)

    if res.findings:
        console.print("\n[bold]Hallazgos:[/bold]")
        for f in res.findings:
            console.print(f"  • {f}")

    _offer_export(console, session, {"cable": res.model_dump()}, prefix="cable-tdr")


async def _action_lldp_cdp(console: Console, session: TerminalSession) -> None:
    nic = _get_active_nic(session)
    if not nic:
        console.print("[red]No hay interfaces de red disponibles.[/red]")
        return

    dur_str = Prompt.ask("Segundos de escucha pasiva LLDP/CDP (recomendado 20-35s)", default="20").strip()
    try:
        duration = max(2.0, min(65.0, float(dur_str)))
    except ValueError:
        duration = 20.0

    with console.status(f"[cyan]Escuchando tramas LLDP y CDP en {nic.name} durante {duration:.0f}s...[/cyan]"):
        res = await listen_lldp_cdp(nic.name, duration_sec=duration)

    session.results["neighbors"] = [n.model_dump() for n in res.neighbors]

    for w in res.warnings:
        console.print(f"[yellow]Aviso:[/yellow] {w}")

    if res.capture_method == "npcap_missing":
        ans = Prompt.ask(
            "¿Quieres descargar y abrir el instalador oficial de Npcap ahora mismo? (s/n)",
            default="s",
        ).strip().lower()
        if ans in ("s", "si", "sí", "y", "yes"):
            from the_other_side.services.addons import download_and_launch_npcap

            with console.status("[cyan]Descargando instalador oficial de Npcap...[/cyan]"):
                dl = await download_and_launch_npcap(launch=True)
            col = "green" if dl["downloaded"] else "yellow"
            console.print(f"[{col}]{dl['message']}[/{col}]")
        return

    if not res.neighbors:
        console.print("[dim]No se capturaron anuncios LLDP ni CDP en la ventana seleccionada.[/dim]")
        return

    for nb in res.neighbors:
        if nb.management_ips:
            session.last_switch_ip = nb.management_ips[0]
        body = (
            f"[bold]Equipo remoto:[/bold] {nb.system_name or 'Desconocido'}  ([cyan]{nb.protocol}[/cyan])\n"
            f"[bold]Puerto switch:[/bold] [green]{nb.port_id or 'N/D'}[/green]"
            + (f" ({nb.port_description})" if nb.port_description else "")
            + "\n"
            f"[bold]VLAN nativa / Voz:[/bold] {nb.vlan_id or '—'} {f'({nb.vlan_name})' if nb.vlan_name else ''} / {nb.voice_vlan_id or '—'}\n"
            f"[bold]IP de gestión:[/bold] {', '.join(nb.management_ips) if nb.management_ips else '—'}\n"
            f"[bold]MAC y fabricante:[/bold] {nb.source_mac} ({nb.source_vendor or 'Desconocido'})\n"
            f"[bold]Plataforma / PoE:[/bold] {nb.platform or '—'}  |  {nb.poe_info or '—'}\n"
            f"[bold]Capacidades:[/bold] {', '.join(nb.capabilities) if nb.capabilities else '—'}"
        )
        if nb.system_description:
            body += f"\n[dim]{nb.system_description}[/dim]"
        console.print(Panel(body, title=f"Vecino {nb.protocol} en {nb.interface}", border_style="green"))

    _offer_export(console, session, {"neighbors": [n.model_dump() for n in res.neighbors]}, prefix="lldp-cdp")


async def _action_mac_oui(console: Console, session: TerminalSession) -> None:
    console.print("\n[bold]Opciones MAC / OUI:[/bold]")
    console.print("  [yellow]1[/yellow] Consultar una o varias MACs (acepta formato Cisco, guiones o texto pegado)")
    console.print("  [yellow]2[/yellow] Descargar base oficial completa del IEEE para uso 100% offline")
    sub = Prompt.ask("Elige opción", choices=["1", "2"], default="1")

    if sub == "2":
        with console.status("[cyan]Descargando tabla oficial IEEE MA-L (oui.csv)...[/cyan]"):
            try:
                info = await mac_oui_service.sync_ieee_oui_database()
                console.print(
                    f"[bold green]Sincronización completada:[/bold green] "
                    f"{info['imported']} fabricantes guardados en {info['db_path']}"
                )
            except Exception as exc:
                console.print(f"[bold red]Error al descargar base IEEE:[/bold red] {exc}")
        return

    raw = Prompt.ask("Introduce una o varias MACs (separadas por espacio o coma)").strip()
    candidates = _extract_mac_candidates(raw)
    if not candidates:
        console.print("[yellow]No se introdujo ninguna MAC.[/yellow]")
        return

    online_ans = Prompt.ask("¿Consultar API en internet si no está en caché local? (s/n)", default="s").strip().lower()
    allow_online = online_ans in ("s", "si", "sí", "y", "yes")

    with console.status(f"[cyan]Resolviendo {len(candidates)} dirección(es) MAC...[/cyan]"):
        results = await mac_oui_service.lookup_many(candidates, allow_online=allow_online)

    dumped = [r.model_dump() for r in results]
    session.results["mac_lookups"] = dumped
    for r in results:
        if r.is_valid:
            session.last_mac = r.mac
            break

    tbl = Table(title="Resultados MAC / OUI", box=box.ROUNDED, expand=True)
    tbl.add_column("MAC", style="bold cyan")
    tbl.add_column("Fabricante", style="bold")
    tbl.add_column("Fuente", width=11)
    tbl.add_column("Tipo / Notas")

    for r in results:
        src_col = "green" if r.source in ("cache", "builtin", "online", "special") else "yellow"
        extra = " | ".join([x for x in [r.device_hint, *r.notes] if x]) or "—"
        tbl.add_row(r.mac or r.query, r.vendor, f"[{src_col}]{r.source}[/{src_col}]", extra)

    console.print(tbl)
    _offer_export(console, session, {"mac_lookups": dumped}, prefix="mac-oui")


async def _action_arp_scan(console: Console, session: TerminalSession) -> None:
    nic = _get_active_nic(session)
    iface = nic.name if nic else None

    mode = Prompt.ask("Modo ARP: [1] Leer tabla ARP pasiva / [2] Escaneo activo de subred", choices=["1", "2"], default="1")
    active = mode == "2"

    with console.status("[cyan]Obteniendo vecinos ARP y resolviendo fabricantes...[/cyan]"):
        res = await scan_arp_neighbors(interface=iface, active_scan=active, allow_online_oui=True)

    dumped = [e.model_dump() for e in res.entries]
    session.results["arp_entries"] = dumped

    for w in res.warnings:
        console.print(f"[yellow]Aviso:[/yellow] {w}")

    tbl = Table(
        title=f"Vecinos ARP ({len(res.entries)} equipos · {res.subnet or 'tabla global'} · {res.method})",
        box=box.ROUNDED,
        expand=True,
    )
    tbl.add_column("IP", style="bold cyan")
    tbl.add_column("MAC", style="bold")
    tbl.add_column("Fabricante")
    tbl.add_column("Interfaz", width=12)
    tbl.add_column("Rol / Estado")

    for e in res.entries:
        role_parts = []
        if e.is_gateway:
            role_parts.append("[bold green]GATEWAY[/bold green]")
        if e.is_locally_administered:
            role_parts.append("[yellow]LAA[/yellow]")
        if e.state:
            role_parts.append(f"[dim]{e.state}[/dim]")
        tbl.add_row(e.ip, e.mac, e.vendor, e.interface or "—", " ".join(role_parts) or "—")

    if not res.entries:
        console.print("[dim]No hay entradas ARP en esta interfaz.[/dim]")
    else:
        console.print(tbl)

    _offer_export(console, session, {"arp_entries": dumped}, prefix="arp-scan")


async def _action_ping_monitor(console: Console, session: TerminalSession) -> None:
    nic = _get_active_nic(session)
    default_target = nic.gateway if (nic and nic.gateway) else "1.1.1.1"
    target = Prompt.ask("IP o dominio a monitorizar", default=default_target).strip() or default_target
    try:
        sanitize_target(target)
    except ValueError as exc:
        console.print(f"[red]{exc}[/red]")
        return

    count_str = Prompt.ask("Número de pings (0 = continuo hasta pulsar Ctrl+C)", default="10").strip()
    try:
        max_count = max(0, int(count_str))
    except ValueError:
        max_count = 10

    interval_str = Prompt.ask("Intervalo en segundos", default="1.0").strip()
    try:
        interval = max(0.25, min(10.0, float(interval_str)))
    except ValueError:
        interval = 1.0

    console.print(f"[dim]Iniciando monitor de ping hacia {target} (pulsa Ctrl+C para detener)...[/dim]")
    rtts_history: list[float | None] = []
    last_sample = None

    def _build_live_panel(sample: Any) -> Panel:
        if sample is None:
            return Panel("Esperando primera respuesta...", title=f"Ping -> {target}", border_style="cyan")
        st_txt = f"[green]{sample.rtt_ms} ms[/green]" if sample.success else f"[bold red]PÉRDIDA ({sample.error or 'timeout'})[/bold red]"
        loss_col = "red" if sample.loss_pct > 5 else ("yellow" if sample.loss_pct > 0 else "green")
        spark = _sparkline(rtts_history)
        text = (
            f"Destino: [bold]{sample.target}[/bold] ({sample.resolved_ip or '—'})   |   "
            f"Enviados: [bold]{sample.sent}[/bold]   Recibidos: [bold]{sample.received}[/bold]   "
            f"Pérdida: [bold {loss_col}]{sample.loss_pct}%[/bold {loss_col}]\n"
            f"Último: {st_txt}   |   "
            f"Mín/Med/Máx: [cyan]{sample.min_ms or '—'} / {sample.avg_ms or '—'} / {sample.max_ms or '—'} ms[/cyan]   |   "
            f"Jitter: [bold]{sample.jitter_ms if sample.jitter_ms is not None else '—'} ms[/bold]\n"
            f"Historial RTT: {spark}"
        )
        return Panel(text, title=f"Monitor Ping en vivo -> {target}", border_style="cyan")

    try:
        with Live(_build_live_panel(None), console=console, refresh_per_second=4) as live:
            async for sample in stream_ping(target, interval_sec=interval, max_count=max_count):
                last_sample = sample
                rtts_history.append(sample.rtt_ms if sample.success else None)
                live.update(_build_live_panel(sample))
    except (KeyboardInterrupt, asyncio.CancelledError):
        console.print("[yellow]Monitor detenido por el usuario.[/yellow]")

    if last_sample is not None:
        summary = last_sample.model_dump()
        session.results["ping_summary"] = summary
        _offer_export(console, session, {"ping_summary": summary}, prefix=f"ping-{target}")


async def _action_traceroute(console: Console, session: TerminalSession) -> None:
    target = Prompt.ask("Destino para Traceroute / MTR", default="1.1.1.1").strip() or "1.1.1.1"
    try:
        sanitize_target(target)
    except ValueError as exc:
        console.print(f"[red]{exc}[/red]")
        return

    hops_str = Prompt.ask("Saltos máximos", default="15").strip()
    probes_str = Prompt.ask("Sondas por salto", default="2").strip()
    max_hops = max(1, min(30, int(hops_str))) if hops_str.isdigit() else 15
    probes = max(1, min(5, int(probes_str))) if probes_str.isdigit() else 2

    with console.status(f"[cyan]Trazando ruta hacia {target} (máx. {max_hops} saltos)...[/cyan]"):
        res = await run_traceroute(target, max_hops=max_hops, probes_per_hop=probes, resolve_names=True)

    dumped = res.model_dump()
    session.results["traceroute"] = dumped

    for w in res.warnings:
        console.print(f"[yellow]Aviso:[/yellow] {w}")

    tbl = Table(
        title=f"Traceroute / MTR -> {res.target} ({res.resolved_ip or 'N/D'}) · {res.total_hops} saltos",
        box=box.ROUNDED,
        expand=True,
    )
    tbl.add_column("#", justify="right", width=4)
    tbl.add_column("IP", style="bold cyan")
    tbl.add_column("Hostname / L2")
    tbl.add_column("Pérdida", justify="right", width=9)
    tbl.add_column("Media", justify="right", width=10)
    tbl.add_column("Mín/Máx", justify="right", width=16)
    tbl.add_column("Jitter", justify="right", width=10)

    for h in res.hops:
        loss_col = "red" if h.loss_pct >= 50 else ("yellow" if h.loss_pct > 0 else "green")
        ident = " · ".join(x for x in (h.hostname, h.mac, h.vendor) if x) or "—"
        avg = f"{h.avg_ms} ms" if h.avg_ms is not None else "*"
        mm = f"{h.min_ms}/{h.max_ms} ms" if h.min_ms is not None else "—"
        jit = f"{h.jitter_ms} ms" if h.jitter_ms is not None else "—"
        tbl.add_row(str(h.hop), h.ip or "* * *", ident, f"[{loss_col}]{h.loss_pct}%[/{loss_col}]", avg, mm, jit)

    console.print(tbl)
    _offer_export(console, session, {"traceroute": dumped}, prefix=f"mtr-{target}")


async def _action_snmp_trace(console: Console, session: TerminalSession) -> None:
    nic = _get_active_nic(session)
    default_sw = session.last_switch_ip or (nic.gateway if nic else "") or ""
    seed_ip = Prompt.ask("IP de gestión del switch inicial", default=default_sw).strip()
    if not seed_ip:
        console.print("[red]Debes indicar la IP del switch inicial.[/red]")
        return
    session.last_switch_ip = seed_ip

    target = Prompt.ask("MAC o IP del equipo a localizar", default=session.last_mac or "").strip()
    if not target:
        console.print("[red]Debes indicar la MAC o IP destino.[/red]")
        return

    community = Prompt.ask("Comunidad SNMPv2c", default="public").strip() or "public"
    port_str = Prompt.ask("Puerto UDP SNMP", default="161").strip()
    port = int(port_str) if port_str.isdigit() else 161

    with console.status(f"[cyan]Trazando saltos L2 desde {seed_ip} para localizar {target}...[/cyan]"):
        res = await trace_l2_switches(
            SnmpTraceRequest(seed_switch_ip=seed_ip, target=target, community=community, port=port)
        )

    dumped = res.model_dump()
    session.results["snmp_trace"] = dumped

    for w in res.warnings:
        console.print(f"[yellow]Aviso:[/yellow] {w}")

    if res.reached_endpoint_port:
        console.print(
            Panel(
                f"[bold green]PUERTO FINAL LOCALIZADO tras {res.total_switch_hops} salto(s) L2[/bold green]\n"
                f"MAC: [bold cyan]{res.target_mac}[/bold cyan] ({res.target_vendor or 'Desconocido'})\n"
                f"Switch: [bold]{res.endpoint_switch}[/bold]  -->  Puerto: [bold green]{res.endpoint_port}[/bold green]",
                border_style="green",
            )
        )

    if res.hops:
        tree = Tree(f"[bold cyan]Ruta L2 para {res.target_mac or target}[/bold cyan]")
        node = tree
        for sh in res.hops:
            spd = _format_speed(sh.egress_speed_mbps) if sh.egress_speed_mbps else "—"
            err_txt = (
                f" [bold red]Err RX/TX: {sh.egress_in_errors or 0}/{sh.egress_out_errors or 0}[/bold red]"
                if (sh.egress_in_errors or 0) + (sh.egress_out_errors or 0) > 0
                else ""
            )
            label = (
                f"[bold]#{sh.hop_index} {sh.sys_name or sh.switch_ip}[/bold] ({sh.switch_ip}) "
                f"→ Puerto [cyan]{sh.egress_port or '—'}[/cyan] [{spd}, VLAN {sh.vlan_id or '—'}, {sh.discovery_protocol}]{err_txt}"
            )
            node = node.add(label)
        if res.reached_endpoint_port:
            node.add(f"[bold green]Equipo final: {res.target_mac} ({res.target_vendor or 'Desconocido'})[/bold green]")
        console.print(tree)

    _offer_export(console, session, {"snmp_trace": dumped}, prefix="snmp-l2")


async def _action_snmp_ports(console: Console, session: TerminalSession) -> None:
    nic = _get_active_nic(session)
    default_sw = session.last_switch_ip or (nic.gateway if nic else "") or ""
    switch_ip = Prompt.ask("IP de gestión del switch", default=default_sw).strip()
    if not switch_ip:
        console.print("[red]Debes indicar la IP del switch.[/red]")
        return
    session.last_switch_ip = switch_ip

    community = Prompt.ask("Comunidad SNMPv2c", default="public").strip() or "public"
    port_str = Prompt.ask("Puerto UDP SNMP", default="161").strip()
    port = int(port_str) if port_str.isdigit() else 161

    with console.status(f"[cyan]Consultando tabla de puertos en {switch_ip}...[/cyan]"):
        res = await inspect_switch_ports(SnmpPortsRequest(switch_ip=switch_ip, community=community, port=port))

    dumped = res.model_dump()
    session.results["snmp_ports"] = dumped

    for w in res.warnings:
        console.print(f"[yellow]Aviso:[/yellow] {w}")

    if not res.ports:
        return

    filt = Prompt.ask("Filtro: [1] Todos / [2] Solo UP / [3] Solo con errores RX/TX", choices=["1", "2", "3"], default="1")
    ports = [
        p
        for p in res.ports
        if (filt == "1") or (filt == "2" and p.oper_status == "up") or (filt == "3" and (p.in_errors + p.out_errors) > 0)
    ]

    tbl = Table(
        title=f"{res.sys_name or res.switch_ip} ({res.up_ports}/{res.total_ports} UP · {res.error_ports} con errores)",
        box=box.ROUNDED,
        expand=True,
    )
    tbl.add_column("Puerto", style="bold cyan")
    tbl.add_column("Alias (ifAlias)")
    tbl.add_column("Estado", width=10)
    tbl.add_column("Velocidad", width=11)
    tbl.add_column("Errores RX/TX", justify="right", width=14)
    tbl.add_column("Vecino LLDP/CDP")

    for p in ports:
        st = "[green]UP[/green]" if p.oper_status == "up" else f"[dim]{p.oper_status or '—'}[/dim]"
        errs = (
            f"[bold red]{p.in_errors}/{p.out_errors}[/bold red]"
            if (p.in_errors + p.out_errors) > 0
            else "[dim]0/0[/dim]"
        )
        nb = f"{p.neighbor_name} ({p.neighbor_port or '—'}) [{p.neighbor_protocol}]" if p.neighbor_name else "—"
        tbl.add_row(p.name, p.alias or "—", st, _format_speed(p.speed_mbps) if p.speed_mbps else "—", errs, nb)

    console.print(tbl)
    _offer_export(console, session, {"snmp_ports": dumped}, prefix=f"switch-ports-{switch_ip}")


async def _action_tools_submenu(console: Console, session: TerminalSession) -> None:
    console.print("\n[bold]Utilidades TCP, DNS y Wake-on-LAN:[/bold]")
    console.print("  [yellow]1[/yellow] Escáner de puertos TCP + banners SSH/HTTP y certificados TLS")
    console.print("  [yellow]2[/yellow] Comparador de latencia DNS multi-servidor")
    console.print("  [yellow]3[/yellow] Enviar Wake-on-LAN (Magic Packet)")
    sub = Prompt.ask("Elige herramienta", choices=["1", "2", "3"], default="1")

    if sub == "1":
        nic = _get_active_nic(session)
        default_ip = nic.gateway if (nic and nic.gateway) else "127.0.0.1"
        target = Prompt.ask("IP o hostname a escanear", default=default_ip).strip() or default_ip
        try:
            sanitize_target(target)
        except ValueError as exc:
            console.print(f"[red]{exc}[/red]")
            return
        prof = Prompt.ask("Perfil: [1] Infraestructura (17p) / [2] Comunes (30p) / [3] Personalizado", choices=["1", "2", "3"], default="1")
        profile = {"1": "infra", "2": "common", "3": "custom"}[prof]
        custom_ports = Prompt.ask("Puertos (ej. 22,80,443,8000-8010)").strip() if profile == "custom" else None

        with console.status(f"[cyan]Escaneando puertos TCP en {target}...[/cyan]"):
            res = await scan_tcp_ports(
                PortScanRequest(target=target, profile=profile, custom_ports=custom_ports, grab_banners=True)  # type: ignore[arg-type]
            )

        dumped = res.model_dump()
        session.results["port_scan"] = dumped
        for w in res.warnings:
            console.print(f"[yellow]Aviso:[/yellow] {w}")

        tbl = Table(
            title=f"Puertos abiertos en {res.target} ({res.resolved_ip or 'N/D'}) — {len(res.open_ports)}/{res.scanned_count} ({res.duration_ms} ms)",
            box=box.ROUNDED,
            expand=True,
        )
        tbl.add_column("Puerto", style="bold cyan", width=8)
        tbl.add_column("Servicio", style="green", width=20)
        tbl.add_column("RTT", justify="right", width=10)
        tbl.add_column("Banner / Título HTTP / TLS")

        for p in res.open_ports:
            info = " | ".join(x for x in (p.http_title, p.banner, p.tls_subject) if x) or "—"
            tbl.add_row(str(p.port), p.service, f"{p.rtt_ms} ms", info)

        if not res.open_ports:
            console.print("[dim]No se detectaron puertos abiertos en este perfil.[/dim]")
        else:
            console.print(tbl)
        _offer_export(console, session, {"port_scan": dumped}, prefix=f"puertos-{target}")

    elif sub == "2":
        hostname = Prompt.ask("Dominio a resolver", default="cloudflare.com").strip() or "cloudflare.com"
        servers_raw = Prompt.ask("Servidores DNS (separados por coma)", default="system, 1.1.1.1, 8.8.8.8").strip()
        servers = [s.strip() for s in servers_raw.split(",") if s.strip()]

        with console.status(f"[cyan]Midiendo resolución DNS de {hostname}...[/cyan]"):
            res = await run_dns_check(DnsCheckRequest(hostname=hostname, servers=servers))

        dumped = res.model_dump()
        session.results["dns_check"] = dumped
        tbl = Table(title=f"Comparador DNS -> {res.hostname}", box=box.ROUNDED, expand=True)
        tbl.add_column("Servidor", style="bold cyan")
        tbl.add_column("Estado", width=10)
        tbl.add_column("Latencia", justify="right", width=12)
        tbl.add_column("Registros A / Error")

        for pr in res.probes:
            st = "[green]OK[/green]" if pr.success else "[red]ERROR[/red]"
            ms = f"{pr.latency_ms} ms" if pr.latency_ms is not None else "—"
            val = ", ".join(pr.records) if pr.success else (pr.error or "Sin respuesta")
            tbl.add_row(pr.server, st, ms, val)

        console.print(tbl)
        _offer_export(console, session, {"dns_check": dumped}, prefix=f"dns-{hostname}")

    else:
        mac = Prompt.ask("Dirección MAC del equipo a encender", default=session.last_mac or "").strip()
        bcast = Prompt.ask("IP de Broadcast", default="255.255.255.255").strip() or "255.255.255.255"
        port_s = Prompt.ask("Puerto UDP", default="9").strip()
        port = int(port_s) if port_s.isdigit() else 9
        res = send_wake_on_lan(WolRequest(mac=mac, broadcast_ip=bcast, port=port))
        session.results["wol"] = res.model_dump()
        if res.success:
            console.print(f"[bold green]{res.message}[/bold green]")
        else:
            console.print(f"[bold red]{res.message}[/bold red]")
        _offer_export(console, session, {"wol": res.model_dump()}, prefix="wol")


def _action_switch_interface(console: Console, session: TerminalSession) -> None:
    nics = list_interfaces()
    if not nics:
        console.print("[red]No se detectaron interfaces de red.[/red]")
        return

    tbl = Table(title="Interfaces de red disponibles", box=box.ROUNDED, expand=True)
    tbl.add_column("#", style="bold yellow", width=4, justify="center")
    tbl.add_column("Interfaz", style="bold cyan")
    tbl.add_column("Estado", width=8)
    tbl.add_column("Velocidad", width=14)
    tbl.add_column("IPv4")
    tbl.add_column("MAC")
    tbl.add_column("Errores RX/TX", justify="right", width=13)

    for idx, n in enumerate(nics, start=1):
        st = "[green]UP[/green]" if n.is_up else "[dim]DOWN[/dim]"
        mark = " *" if n.name == session.selected_interface else ""
        tbl.add_row(
            str(idx),
            f"{n.name}{mark}",
            st,
            _format_speed(n.speed_mbps),
            n.ipv4[0] if n.ipv4 else "—",
            n.mac or "—",
            f"{n.rx_errors}/{n.tx_errors}",
        )

    console.print(tbl)
    sel = Prompt.ask("Elige el número de interfaz (Enter para mantener actual)", default="").strip()
    if sel.isdigit():
        i = int(sel)
        if 1 <= i <= len(nics):
            session.selected_interface = nics[i - 1].name
            console.print(f"[green]Interfaz activa cambiada a:[/green] [bold]{session.selected_interface}[/bold]")


def _action_export_session(console: Console, session: TerminalSession) -> None:
    if not session.results:
        console.print("[yellow]Todavía no has ejecutado ninguna prueba en esta sesión.[/yellow]")
        return

    fmt_ans = Prompt.ask("Formato de exportación: [1] Markdown (.md) / [2] Texto plano (.txt)", choices=["1", "2"], default="1")
    fmt = "txt" if fmt_ans == "2" else "md"
    custom = Prompt.ask(f"Ruta o nombre de archivo (Enter para automático .{fmt})", default="", show_default=False).strip()

    try:
        saved = save_report_file(
            session.build_payload(),
            fmt=fmt,  # type: ignore[arg-type]
            output_path=custom or None,
            prefix="informe-sesion-the-other-side",
        )
        console.print(f"[bold green]Informe completo de sesión guardado en:[/bold green] {saved}")
    except Exception as exc:
        console.print(f"[bold red]Error guardando informe:[/bold red] {exc}")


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

        tbl = Table(
            title="Centro de Descargas y Complementos (bajo demanda)",
            box=box.ROUNDED,
            border_style="cyan",
            expand=True,
        )
        tbl.add_column("Opción", style="bold yellow", width=8, justify="center")
        tbl.add_column("Complemento", style="bold", width=34)
        tbl.add_column("Estado actual", width=26)
        tbl.add_column("Para qué sirve", style="dim")

        oui_st = (
            f"[green]Offline completa ({st['oui_cached_count']} caché)[/green]"
            if st["oui_cached_count"] > 500
            else f"[yellow]Básica ({st['oui_builtin_count']} integrados)[/yellow]"
        )
        tbl.add_row("1", "Base oficial IEEE OUI (MACs)", oui_st, "+37.000 fabricantes de red 100% sin internet")

        iana_st = (
            f"[green]Instalada ({st['iana_ports_count']} puertos)[/green]"
            if st["iana_ports_count"] > 0
            else "[yellow]Solo 35 puertos básicos[/yellow]"
        )
        tbl.add_row("2", "Catálogo de puertos TCP (IANA)", iana_st, "Miles de nombres de servicios offline en escáner TCP")

        if is_win:
            np_st = "[green]Instalado (wpcap.dll)[/green]" if st["npcap_installed"] else "[red]No instalado[/red]"
            tbl.add_row("3", "Driver Npcap para Windows", np_st, "Habilita escucha pasiva LLDP y CDP en el cable")
        elif is_lin:
            eth_st = "[green]ethtool OK[/green]" if st["ethtool_installed"] else "[red]Falta ethtool[/red]"
            lldp_st = " · [green]lldpctl OK[/green]" if st["lldpctl_installed"] else ""
            tbl.add_row("3", "Utilidades Linux (ethtool/lldpd)", f"{eth_st}{lldp_st}", "Habilita test físico TDR de cable cortado")
        else:
            tbl.add_row("3", "Driver L2 del sistema", "[dim]N/A[/dim]", "Solo aplica a Windows/Linux")

        tbl.add_row("4", "Comprobar actualización (.exe)", f"[cyan]Actual: v{__version__}[/cyan]", "Busca y descarga la última versión desde GitHub")
        tbl.add_row("0", "Volver al menú principal", "", "")

        console.print()
        console.print(tbl)
        console.print(f"[dim]Carpeta de caché local: {st['cache_dir']}[/dim]")

        choice = Prompt.ask("Elige complemento a descargar", choices=["0", "1", "2", "3", "4"], default="0")
        if choice == "0":
            break
        elif choice == "1":
            with console.status("[cyan]Descargando tabla oficial IEEE MA-L (oui.csv)...[/cyan]"):
                try:
                    info = await mac_oui_service.sync_ieee_oui_database()
                    console.print(
                        f"[bold green]Base IEEE OUI instalada:[/bold green] {info['imported']} fabricantes guardados offline."
                    )
                except Exception as exc:
                    console.print(f"[bold red]Error descargando base IEEE:[/bold red] {exc}")
        elif choice == "2":
            with console.status("[cyan]Descargando catálogo oficial IANA de puertos TCP...[/cyan]"):
                try:
                    info = await sync_iana_ports_database()
                    console.print(
                        f"[bold green]Base IANA instalada:[/bold green] {info['imported']} puertos TCP guardados en {info['path']}"
                    )
                except Exception as exc:
                    console.print(f"[bold red]Error descargando puertos IANA:[/bold red] {exc}")
        elif choice == "3":
            if is_win:
                with console.status("[cyan]Descargando instalador oficial de Npcap desde npcap.com...[/cyan]"):
                    try:
                        dl = await download_and_launch_npcap(launch=True)
                        col = "green" if dl["downloaded"] else "yellow"
                        console.print(f"[{col}]{dl['message']}[/{col}]")
                    except Exception as exc:
                        console.print(f"[bold red]Error descargando Npcap:[/bold red] {exc}")
            elif is_lin:
                console.print(
                    "[cyan]Para habilitar TDR de cable cortado y demonio LLDP en Debian/Ubuntu ejecuta:[/cyan]\n"
                    "  [bold]sudo apt update && sudo apt install -y ethtool lldpd[/bold]"
                )
        elif choice == "4":
            with console.status("[cyan]Consultando última Release en GitHub...[/cyan]"):
                try:
                    rel = await check_latest_github_release()
                except Exception as exc:
                    console.print(f"[bold red]No se pudo consultar GitHub Releases:[/bold red] {exc}")
                    continue

            console.print(
                f"Versión instalada: [bold]{rel['current_version']}[/bold]  |  "
                f"Última en GitHub: [bold green]{rel['latest_tag'] or 'N/D'}[/bold green]  ({rel['release_url']})"
            )
            if rel.get("asset_url") and rel.get("asset_name"):
                mb = f"{rel['asset_size'] / (1024 * 1024):.1f} MB" if rel.get("asset_size") else ""
                ans = Prompt.ask(
                    f"¿Descargar {rel['asset_name']} ({mb}) en esta carpeta? (s/n)",
                    default="n",
                ).strip().lower()
                if ans in ("s", "si", "sí", "y", "yes"):
                    with console.status(f"[cyan]Descargando {rel['asset_name']}...[/cyan]"):
                        saved = await download_release_asset(rel["asset_url"], rel["asset_name"])
                    console.print(f"[bold green]Descargado en:[/bold green] {saved}")
            else:
                console.print("[dim]No se encontró un binario compatible en la última release.[/dim]")


# ---------------------------------------------------------------------------
# Bucle interactivo principal
# ---------------------------------------------------------------------------

async def run_interactive_cli(console: Console | None = None) -> None:
    """Inicia la experiencia interactiva completa en terminal (CMD / PowerShell / bash)."""
    con = console or Console()
    session = TerminalSession()
    _get_active_nic(session)

    _render_banner(con, session)

    while True:
        con.print()
        _render_main_menu(con, session)
        try:
            option = Prompt.ask("\nSelecciona una opción", default="0").strip().lower()
        except (KeyboardInterrupt, EOFError):
            con.print("\n[cyan]Hasta pronto.[/cyan]")
            break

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
                await _action_ping_monitor(con, session)
            elif option == "7":
                await _action_traceroute(con, session)
            elif option == "8":
                await _action_snmp_trace(con, session)
            elif option == "9":
                await _action_snmp_ports(con, session)
            elif option == "10":
                await _action_tools_submenu(con, session)
            elif option == "c":
                _action_switch_interface(con, session)
            elif option == "d":
                await _action_addons_center(con, session)
            elif option == "e":
                _action_export_session(con, session)
            else:
                con.print("[yellow]Opción no reconocida. Elige un número del 1 al 10, C, D, E o 0.[/yellow]")
        except (KeyboardInterrupt, asyncio.CancelledError):
            con.print("\n[yellow]Operación cancelada. Volviendo al menú principal.[/yellow]")
        except Exception as exc:
            con.print(f"[bold red]Error ejecutando la opción:[/bold red] {exc}")


def start_terminal_app() -> None:
    try:
        asyncio.run(run_interactive_cli())
    except KeyboardInterrupt:
        pass
