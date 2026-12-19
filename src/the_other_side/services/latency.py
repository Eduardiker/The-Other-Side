"""Motor de latencia continua (ping/jitter/pérdida) y traceroute / MTR multiplataforma."""

from __future__ import annotations

import asyncio
import platform
import re
import shutil
import socket
import time
from collections.abc import AsyncIterator

from the_other_side.models import PingSample, TracerouteHop, TracerouteResponse
from the_other_side.services.discovery import _read_os_arp_table
from the_other_side.services.mac_oui import mac_oui_service, normalize_mac

# Soporta salidas de ping en inglés y español (Linux, macOS, Windows)
RTT_RE = re.compile(r"(?:time|tiempo)\s*[=<]\s*([0-9]+(?:[.,][0-9]+)?)\s*m?s", re.IGNORECASE)
TTL_RE = re.compile(r"ttl\s*=\s*(\d+)", re.IGNORECASE)
IP_RE = re.compile(r"\b(\d{1,3}(?:\.\d{1,3}){3})\b")
FROM_IP_RE = re.compile(r"(?:from|desde|de)\s+(?:[^\s(]+\s+\()?(\d{1,3}(?:\.\d{1,3}){3})\)?", re.IGNORECASE)


def sanitize_target(target: str) -> str:
    """Valida que el destino sea un hostname o IP seguro antes de pasarlo a subprocess."""
    cleaned = (target or "").strip()
    if not cleaned or len(cleaned) > 253:
        raise ValueError("Destino vacío o demasiado largo.")
    if not re.fullmatch(r"[A-Za-z0-9._:\-]+", cleaned):
        raise ValueError("El destino contiene caracteres no permitidos.")
    if cleaned.startswith("-"):
        raise ValueError("El destino no puede comenzar por '-'.")
    return cleaned


async def resolve_host(target: str) -> str | None:
    try:
        loop = asyncio.get_running_loop()
        infos = await loop.getaddrinfo(target, None, family=socket.AF_INET)
        if infos:
            return str(infos[0][4][0])
    except Exception:
        pass
    return None


async def reverse_dns(ip: str, timeout: float = 0.6) -> str | None:
    try:
        loop = asyncio.get_running_loop()
        host, _, _ = await asyncio.wait_for(loop.run_in_executor(None, socket.gethostbyaddr, ip), timeout=timeout)
        return host
    except Exception:
        return None


def parse_ping_output(output: str) -> tuple[bool, float | None, int | None, str | None]:
    """Extrae (éxito, rtt_ms, ttl, responder_ip) de la salida de un ping individual."""
    rtt: float | None = None
    ttl: int | None = None
    responder_ip: str | None = None

    m_rtt = RTT_RE.search(output)
    if m_rtt:
        rtt = float(m_rtt.group(1).replace(",", "."))
    m_ttl = TTL_RE.search(output)
    if m_ttl:
        ttl = int(m_ttl.group(1))

    for line in output.splitlines():
        if any(tok in line.lower() for tok in ("bytes from", "respuesta desde", "reply from", "exceeded", "agotado", "expirado")):
            m_from = FROM_IP_RE.search(line)
            if m_from:
                responder_ip = m_from.group(1)
                break
            m_any = IP_RE.search(line)
            if m_any:
                responder_ip = m_any.group(1)
                break

    success = rtt is not None
    return success, rtt, ttl, responder_ip


async def ping_once(target: str, timeout_sec: float = 1.5, ttl: int | None = None) -> tuple[bool, float | None, int | None, str | None, str | None]:
    """Ejecuta un único ping ICMP multiplataforma (con soporte opcional de TTL para traceroute sin root)."""
    clean_target = sanitize_target(target)
    system = platform.system().lower()
    timeout_ms = max(200, int(timeout_sec * 1000))
    timeout_s = max(1, int(round(timeout_sec)))

    if system == "windows":
        cmd = ["ping", "-n", "1", "-w", str(timeout_ms)]
        if ttl is not None:
            cmd.extend(["-i", str(ttl)])
        cmd.append(clean_target)
    else:
        cmd = ["ping", "-n", "-c", "1", "-W", str(timeout_s)]
        if ttl is not None:
            cmd.extend(["-t", str(ttl)])
        cmd.append(clean_target)

    t0 = time.perf_counter()
    try:
        proc = await asyncio.create_subprocess_exec(
            *cmd,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        stdout_b, stderr_b = await asyncio.wait_for(proc.communicate(), timeout=timeout_sec + 1.5)
    except asyncio.TimeoutError:
        try:
            proc.kill()
        except Exception:
            pass
        return False, None, None, None, "Timeout"
    except FileNotFoundError:
        return False, None, None, None, "Comando 'ping' no disponible en el sistema"

    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    out = stdout_b.decode("utf-8", errors="replace") + "\n" + stderr_b.decode("utf-8", errors="replace")
    success, rtt, parsed_ttl, responder_ip = parse_ping_output(out)

    # Si hubo TTL exceeded en un probe de traceroute, ping sale con rc != 0 pero reporta la IP del salto
    if not success and ttl is not None and responder_ip:
        return False, round(elapsed_ms, 2), parsed_ttl, responder_ip, None

    if not success:
        err = "Sin respuesta"
        low = out.lower()
        if "unreachable" in low or "inaccesible" in low:
            err = "Destino inaccesible"
        elif "could not find" in low or "name or service not known" in low or "temporary failure" in low:
            err = "No se pudo resolver DNS"
        return False, None, parsed_ttl, responder_ip, err

    return True, round(rtt if rtt is not None else elapsed_ms, 2), parsed_ttl, responder_ip, None


async def stream_ping(
    target: str,
    interval_sec: float = 1.0,
    max_count: int = 0,
) -> AsyncIterator[PingSample]:
    """Generador asíncrono de muestras de ping continuo con estadísticas de latencia, pérdida y jitter."""
    clean_target = sanitize_target(target)
    resolved_ip = await resolve_host(clean_target)
    interval_sec = max(0.25, min(interval_sec, 10.0))

    sent = 0
    received = 0
    rtts: list[float] = []
    diffs: list[float] = []
    last_rtt: float | None = None

    while max_count <= 0 or sent < max_count:
        seq = sent + 1
        t_start = time.perf_counter()
        ok, rtt, ttl, responder_ip, err = await ping_once(clean_target, timeout_sec=min(2.0, interval_sec + 0.8))
        sent += 1
        if ok and rtt is not None:
            received += 1
            rtts.append(rtt)
            if last_rtt is not None:
                diffs.append(abs(rtt - last_rtt))
            last_rtt = rtt
            if not resolved_ip and responder_ip:
                resolved_ip = responder_ip

        loss_pct = round(((sent - received) / sent) * 100.0, 1)
        min_ms = round(min(rtts), 2) if rtts else None
        avg_ms = round(sum(rtts) / len(rtts), 2) if rtts else None
        max_ms = round(max(rtts), 2) if rtts else None
        jitter_ms = round(sum(diffs) / len(diffs), 2) if diffs else (0.0 if len(rtts) == 1 else None)

        yield PingSample(
            seq=seq,
            target=clean_target,
            resolved_ip=resolved_ip,
            success=ok,
            rtt_ms=rtt,
            ttl=ttl,
            timestamp=time.time(),
            sent=sent,
            received=received,
            loss_pct=loss_pct,
            min_ms=min_ms,
            avg_ms=avg_ms,
            max_ms=max_ms,
            jitter_ms=jitter_ms,
            error=err,
        )

        elapsed = time.perf_counter() - t_start
        sleep_time = max(0.0, interval_sec - elapsed)
        if max_count <= 0 or sent < max_count:
            await asyncio.sleep(sleep_time)


def parse_traceroute_lines(output: str) -> list[tuple[int, str | None, list[float]]]:
    """Parsea la salida de `traceroute -n` (Linux/macOS) o `tracert -d` (Windows)."""
    hops: list[tuple[int, str | None, list[float]]] = []
    for line in output.splitlines():
        m_hop = re.match(r"^\s*(\d{1,2})\s+(.*)$", line)
        if not m_hop:
            continue
        hop_num = int(m_hop.group(1))
        rest = m_hop.group(2).strip()
        if not rest:
            continue

        m_ip = IP_RE.search(rest)
        ip = m_ip.group(1) if m_ip else None
        rtts: list[float] = []
        for m_ms in re.finditer(r"([0-9]+(?:[.,][0-9]+)?)\s*ms", rest, re.IGNORECASE):
            rtts.append(float(m_ms.group(1).replace(",", ".")))
        # En Windows `<1 ms` aparece sin dígito decimal
        for _ in re.finditer(r"<\s*1\s*ms", rest, re.IGNORECASE):
            rtts.append(0.5)

        hops.append((hop_num, ip, rtts))
    return hops


async def _enrich_hops_with_arp_and_dns(
    raw_hops: list[tuple[int, str | None, list[float], int]],
    resolve_names: bool = True,
) -> list[TracerouteHop]:
    arp_by_ip: dict[str, str] = {}
    for row in _read_os_arp_table():
        ip = row.get("ip")
        mac = row.get("mac")
        if ip and mac:
            norm_mac, _ = normalize_mac(mac)
            if norm_mac:
                arp_by_ip[ip] = norm_mac

    hops: list[TracerouteHop] = []
    for hop_num, ip, rtts, sent in raw_hops:
        received = len(rtts)
        loss_pct = round(((sent - received) / sent) * 100.0, 1) if sent > 0 else (100.0 if not ip else 0.0)
        diffs = [abs(rtts[i] - rtts[i - 1]) for i in range(1, len(rtts))]
        jitter = round(sum(diffs) / len(diffs), 2) if diffs else (0.0 if received == 1 else None)

        hostname = await reverse_dns(ip) if (ip and resolve_names) else None
        mac = arp_by_ip.get(ip) if ip else None
        vendor: str | None = None
        if mac:
            res = await mac_oui_service.lookup(mac, allow_online=True)
            vendor = res.vendor

        hops.append(
            TracerouteHop(
                hop=hop_num,
                ip=ip,
                hostname=hostname,
                mac=mac,
                vendor=vendor,
                sent=sent,
                received=received,
                loss_pct=loss_pct,
                last_ms=round(rtts[-1], 2) if rtts else None,
                avg_ms=round(sum(rtts) / len(rtts), 2) if rtts else None,
                min_ms=round(min(rtts), 2) if rtts else None,
                max_ms=round(max(rtts), 2) if rtts else None,
                jitter_ms=jitter,
                is_timeout=ip is None,
            )
        )
    return hops


async def run_traceroute(
    target: str,
    max_hops: int = 20,
    probes_per_hop: int = 3,
    resolve_names: bool = True,
) -> TracerouteResponse:
    """Ejecuta un traceroute / MTR multiplataforma con latencia, jitter, pérdida y MAC del gateway."""
    clean_target = sanitize_target(target)
    max_hops = max(1, min(max_hops, 30))
    probes_per_hop = max(1, min(probes_per_hop, 5))

    resolved_ip = await resolve_host(clean_target)
    warnings: list[str] = []
    system = platform.system().lower()

    if not resolved_ip:
        return TracerouteResponse(
            target=clean_target,
            resolved_ip=None,
            reached=False,
            method="dns_error",
            warnings=[f"No se pudo resolver '{clean_target}' a una dirección IPv4."],
        )

    # 1) Preferir comando nativo traceroute / tracert si existe
    raw_hops: list[tuple[int, str | None, list[float], int]] = []
    method = "ping_ttl_fallback"

    if system == "windows" and shutil.which("tracert"):
        method = "windows_tracert"
        proc = await asyncio.create_subprocess_exec(
            "tracert", "-d", "-h", str(max_hops), "-w", "1200", resolved_ip,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        stdout_b, _ = await asyncio.wait_for(proc.communicate(), timeout=max_hops * 4 + 10)
        parsed = parse_traceroute_lines(stdout_b.decode("utf-8", errors="replace"))
        raw_hops = [(h, ip, rtts, 3) for h, ip, rtts in parsed]

    elif system != "windows" and shutil.which("traceroute"):
        method = "unix_traceroute"
        proc = await asyncio.create_subprocess_exec(
            "traceroute", "-n", "-m", str(max_hops), "-q", str(probes_per_hop), "-w", "1.5", resolved_ip,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        stdout_b, _ = await asyncio.wait_for(proc.communicate(), timeout=max_hops * 4 + 10)
        parsed = parse_traceroute_lines(stdout_b.decode("utf-8", errors="replace"))
        raw_hops = [(h, ip, rtts, probes_per_hop) for h, ip, rtts in parsed]

    else:
        # 2) Fallback multiplataforma 100% sin root usando `ping` con TTL incremental
        method = "ping_ttl_mtr"
        consecutive_timeouts = 0
        for ttl in range(1, max_hops + 1):
            hop_ip: str | None = None
            rtts: list[float] = []
            reached_here = False

            for _ in range(probes_per_hop):
                ok, rtt, _, responder_ip, _ = await ping_once(resolved_ip, timeout_sec=1.2, ttl=ttl)
                if responder_ip:
                    hop_ip = responder_ip
                if rtt is not None and (ok or responder_ip):
                    rtts.append(rtt)
                if ok and (responder_ip == resolved_ip or responder_ip is None):
                    hop_ip = resolved_ip
                    reached_here = True

            raw_hops.append((ttl, hop_ip, rtts, probes_per_hop))
            if reached_here or hop_ip == resolved_ip:
                break
            if hop_ip is None:
                consecutive_timeouts += 1
                if consecutive_timeouts >= 4:
                    warnings.append("Se detuvo el trazado tras 4 saltos consecutivos sin respuesta ICMP.")
                    break
            else:
                consecutive_timeouts = 0

    hops = await _enrich_hops_with_arp_and_dns(raw_hops, resolve_names=resolve_names)
    reached = any(h.ip == resolved_ip for h in hops)

    return TracerouteResponse(
        target=clean_target,
        resolved_ip=resolved_ip,
        total_hops=len(hops),
        reached=reached,
        hops=hops,
        method=method,
        warnings=warnings,
    )
