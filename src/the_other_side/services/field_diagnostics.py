"""Diagnósticos avanzados de campo: Path-MTU Discovery (fragmentación/VPN) y Analizador Wi-Fi."""

from __future__ import annotations

import asyncio
import platform
import re
import shutil
import time
from typing import Any

from the_other_side.services.latency import parse_ping_output, resolve_host, sanitize_target
from the_other_side.services.mac_oui import mac_oui_service, normalize_mac

IP_ICMP_HEADER_BYTES = 28  # 20 bytes IPv4 + 8 bytes ICMP

FRAG_ERROR_HINTS = (
    "needs to be fragmented",
    "necesario fragmentar",
    "frag needed",
    "message too long",
    "packet too big",
    "emsgsize",
    "df set",
)
MTU_HINT_RE = re.compile(r"mtu\s*[=:]\s*(\d{3,4})", re.IGNORECASE)


def classify_mtu_diagnosis(path_mtu: int) -> tuple[str, str]:
    """Devuelve (estado, diagnóstico técnico en español) según el Path-MTU detectado."""
    if path_mtu >= 9000:
        return "ok", f"Jumbo Frames activos (MTU {path_mtu} B): óptimo para almacenamiento / trunk datacenter."
    if path_mtu >= 1500:
        return "ok", "MTU estándar Ethernet (1500 B) sin fragmentación en toda la ruta."
    if path_mtu == 1492:
        return "warn", "MTU 1492 B (típico de enlaces PPPoE / fibra FTTH). Ajusta TCP MSS clamping a 1452 B si hay cortes."
    if 1420 <= path_mtu < 1500:
        return (
            "warn",
            f"MTU reducido ({path_mtu} B): típico de encapsulación WireGuard, GRE, VXLAN o MPLS. Recomendado MSS clamping = {path_mtu - 40} B.",
        )
    if 1280 <= path_mtu < 1420:
        return (
            "warn",
            f"MTU típico de túnel VPN IPSec / SSL-VPN ({path_mtu} B). Si las aplicaciones lentas o páginas HTTPS fallan, fija MSS = {path_mtu - 40} B.",
        )
    return (
        "critical",
        f"MTU muy bajo ({path_mtu} B): posible cuello de botella, doble túnel o filtrado ICMP PMTUD (blackhole). Fija MSS = {max(536, path_mtu - 40)} B.",
    )


def _build_df_ping_cmd(target_ip: str, payload_bytes: int, timeout_sec: float) -> list[str]:
    system = platform.system().lower()
    if system == "windows":
        timeout_ms = max(400, int(timeout_sec * 1000))
        return ["ping", "-n", "1", "-f", "-l", str(payload_bytes), "-w", str(timeout_ms), target_ip]
    if system == "darwin":
        timeout_ms = max(400, int(timeout_sec * 1000))
        return ["ping", "-c", "1", "-D", "-s", str(payload_bytes), "-W", str(timeout_ms), target_ip]
    # Linux (iputils ping)
    timeout_s = max(1, int(round(timeout_sec)))
    return ["ping", "-c", "1", "-M", "do", "-s", str(payload_bytes), "-W", str(timeout_s), target_ip]


async def _probe_df_payload(target_ip: str, payload_bytes: int, timeout_sec: float = 1.5) -> dict[str, Any]:
    """Lanza un único ping con bit DF (Don't Fragment) para el tamaño de payload indicado."""
    cmd = _build_df_ping_cmd(target_ip, payload_bytes, timeout_sec)
    try:
        proc = await asyncio.create_subprocess_exec(
            *cmd,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        stdout_b, stderr_b = await asyncio.wait_for(proc.communicate(), timeout=timeout_sec + 1.5)
    except asyncio.TimeoutError:
        try:
            proc.kill()  # type: ignore[possibly-undefined]
        except Exception:
            pass
        return {
            "payload": payload_bytes,
            "mtu": payload_bytes + IP_ICMP_HEADER_BYTES,
            "ok": False,
            "rtt_ms": None,
            "reason": "timeout",
            "hint_mtu": None,
        }
    except Exception as exc:
        return {
            "payload": payload_bytes,
            "mtu": payload_bytes + IP_ICMP_HEADER_BYTES,
            "ok": False,
            "rtt_ms": None,
            "reason": str(exc),
            "hint_mtu": None,
        }

    raw_out = (stdout_b + b"\n" + stderr_b).decode("utf-8", errors="ignore")
    lower = raw_out.lower()
    hint_match = MTU_HINT_RE.search(raw_out)
    hint_mtu = int(hint_match.group(1)) if hint_match else None

    frag_detected = any(h in lower for h in FRAG_ERROR_HINTS)
    ping_ok, rtt_ms, _, _ = parse_ping_output(raw_out)

    ok = proc.returncode == 0 and not frag_detected and (ping_ok or "ttl=" in lower)
    reason = "ok" if ok else ("fragmentacion" if frag_detected else "sin respuesta")
    return {
        "payload": payload_bytes,
        "mtu": payload_bytes + IP_ICMP_HEADER_BYTES,
        "ok": ok,
        "rtt_ms": round(rtt_ms, 2) if rtt_ms is not None else None,
        "reason": reason,
        "hint_mtu": hint_mtu,
    }


async def discover_path_mtu(
    target: str,
    max_mtu: int = 1500,
    min_mtu: int = 576,
    timeout_sec: float = 1.5,
    probe_fn: Any | None = None,
) -> dict[str, Any]:
    """Descubre el Path-MTU máximo sin fragmentación hacia `target` mediante búsqueda binaria con bit DF."""
    clean = sanitize_target(target)
    t0 = time.perf_counter()
    prober = probe_fn or _probe_df_payload

    resolved_ip = await resolve_host(clean)
    if not resolved_ip:
        return {
            "target": clean,
            "resolved_ip": None,
            "status": "error",
            "path_mtu": None,
            "max_payload": None,
            "recommended_mss": None,
            "diagnosis": f"No se pudo resolver '{clean}' a una IPv4.",
            "duration_ms": round((time.perf_counter() - t0) * 1000.0, 1),
            "probes": [],
        }

    max_payload = max(64, min(9000, max_mtu) - IP_ICMP_HEADER_BYTES)
    min_payload = max(64, min(min_mtu - IP_ICMP_HEADER_BYTES, max_payload))
    probes: list[dict[str, Any]] = []

    # 1. Comprobación base de conectividad ICMP
    base_probe = await prober(resolved_ip, 64, timeout_sec)
    probes.append(base_probe)
    if not base_probe["ok"]:
        return {
            "target": clean,
            "resolved_ip": resolved_ip,
            "status": "error",
            "path_mtu": None,
            "max_payload": None,
            "recommended_mss": None,
            "diagnosis": "El destino no responde a ICMP ping básico (64 B). Path-MTU requiere que el host permita ICMP Echo.",
            "duration_ms": round((time.perf_counter() - t0) * 1000.0, 1),
            "probes": probes,
        }

    # 2. Comprobación rápida del límite superior (ej. 1500 B estándar o 9000 B jumbo)
    top_probe = await prober(resolved_ip, max_payload, timeout_sec)
    probes.append(top_probe)
    if top_probe["ok"]:
        best_payload = max_payload
    else:
        lo = 64
        hi = max_payload - 1
        # Si el router devolvió pista de MTU en el ICMP Frag Needed, ajustamos cota superior
        if top_probe.get("hint_mtu"):
            hint_payload = top_probe["hint_mtu"] - IP_ICMP_HEADER_BYTES
            if 64 <= hint_payload <= hi:
                hint_probe = await prober(resolved_ip, hint_payload, timeout_sec)
                probes.append(hint_probe)
                if hint_probe["ok"]:
                    lo = hint_payload
                    hi = min(hi, hint_payload + 8)
                else:
                    hi = hint_payload - 1

        # Si el rango mínimo configurado funciona, empezamos desde ahí para acelerar
        if lo < min_payload <= hi:
            min_probe = await prober(resolved_ip, min_payload, timeout_sec)
            probes.append(min_probe)
            if min_probe["ok"]:
                lo = min_payload
            else:
                hi = min_payload - 1

        while lo < hi:
            mid = (lo + hi + 1) // 2
            pr = await prober(resolved_ip, mid, timeout_sec)
            probes.append(pr)
            if pr["ok"]:
                lo = mid
            else:
                hi = mid - 1
        best_payload = lo

    path_mtu = best_payload + IP_ICMP_HEADER_BYTES
    status, diagnosis = classify_mtu_diagnosis(path_mtu)

    return {
        "target": clean,
        "resolved_ip": resolved_ip,
        "status": status,
        "path_mtu": path_mtu,
        "max_payload": best_payload,
        "recommended_mss": max(536, path_mtu - 40),
        "diagnosis": diagnosis,
        "duration_ms": round((time.perf_counter() - t0) * 1000.0, 1),
        "probes": probes,
    }


# ---------------------------------------------------------------------------
# Analizador Wi-Fi (Windows netsh / Linux nmcli / iw)
# ---------------------------------------------------------------------------

def _pct_to_dbm(pct: int) -> int:
    pct = max(0, min(100, pct))
    return int(round((pct / 2.0) - 100.0))


def _dbm_to_pct(dbm: int) -> int:
    if dbm <= -100:
        return 0
    if dbm >= -50:
        return 100
    return int(round(2 * (dbm + 100)))


def _channel_to_band(channel: int | None, freq_mhz: int | None = None) -> str:
    if freq_mhz:
        if 2400 <= freq_mhz <= 2500:
            return "2.4 GHz"
        if 5000 <= freq_mhz <= 5900:
            return "5 GHz"
        if freq_mhz >= 5925:
            return "6 GHz"
    if channel is None:
        return "N/D"
    if 1 <= channel <= 14:
        return "2.4 GHz"
    if 32 <= channel <= 177:
        return "5 GHz"
    return "6 GHz"


def _classify_wifi_security(security: str) -> tuple[str, str]:
    sec = (security or "").upper()
    if "WEP" in sec:
        return "CRITICO", "WEP roto (inseguro)"
    if "WPA3" in sec or "SAE" in sec:
        return "OPTIMO", "WPA3"
    if "WPA2" in sec:
        if "TKIP" in sec and "CCMP" not in sec and "AES" not in sec:
            return "MEDIO", "WPA2 con TKIP legacy"
        return "OK", "WPA2"
    if "WPA" in sec:
        return "MEDIO", "WPA1 obsoleto"
    if not sec or sec in ("--", "NONE", "OPEN", "ABIERTA") or any(k in sec for k in ("OPEN", "ABIERTA", "NINGUNA", "NONE")):
        return "CRITICO", "Red abierta sin cifrado"
    return "OK", security.strip() or "Desconocida"


def _enrich_wifi_entry(entry: dict[str, Any]) -> dict[str, Any]:
    bssid_raw = entry.get("bssid") or ""
    norm_mac, _ = normalize_mac(bssid_raw)
    bssid = norm_mac or bssid_raw.upper()
    vendor = mac_oui_service.lookup_sync_offline(bssid).vendor if norm_mac else "Desconocido"
    sec_level, sec_note = _classify_wifi_security(entry.get("security") or "")
    channel = entry.get("channel")
    band = entry.get("band") or _channel_to_band(channel, entry.get("freq_mhz"))

    signal_pct = entry.get("signal_pct")
    signal_dbm = entry.get("signal_dbm")
    if signal_pct is not None and signal_dbm is None:
        signal_dbm = _pct_to_dbm(int(signal_pct))
    elif signal_dbm is not None and signal_pct is None:
        signal_pct = _dbm_to_pct(int(signal_dbm))

    return {
        "ssid": (entry.get("ssid") or "").strip() or "<Oculta>",
        "bssid": bssid or "—",
        "vendor": vendor,
        "channel": channel,
        "band": band,
        "signal_pct": signal_pct if signal_pct is not None else 0,
        "signal_dbm": signal_dbm if signal_dbm is not None else -100,
        "security": (entry.get("security") or "Open").strip() or "Open",
        "security_level": sec_level,
        "security_note": sec_note,
        "radio": entry.get("radio") or "",
        "in_use": bool(entry.get("in_use", False)),
    }


def parse_netsh_wifi_output(text: str) -> list[dict[str, Any]]:
    """Parsea la salida de `netsh wlan show networks mode=bssid` (Windows ES/EN)."""
    results: list[dict[str, Any]] = []
    cur_ssid: str | None = None
    cur_auth = ""
    cur_cipher = ""
    cur_bssid: dict[str, Any] | None = None

    def _flush_bssid() -> None:
        nonlocal cur_bssid
        if cur_bssid and cur_bssid.get("bssid"):
            sec_parts = [p for p in (cur_auth, cur_cipher) if p]
            cur_bssid["security"] = " / ".join(sec_parts) if sec_parts else "Open"
            results.append(_enrich_wifi_entry(cur_bssid))
        cur_bssid = None

    for raw_line in (text or "").splitlines():
        line = raw_line.strip()
        if not line or ":" not in line:
            continue
        key, val = [p.strip() for p in line.split(":", 1)]
        kl = key.lower()

        if re.match(r"^ssid\s+\d+$", kl):
            _flush_bssid()
            cur_ssid = val
            cur_auth = ""
            cur_cipher = ""
        elif kl.startswith(("autenticaci", "authentication")):
            cur_auth = val
        elif kl.startswith(("cifrado", "encryption")):
            cur_cipher = val
        elif re.match(r"^bssid\s+\d+$", kl):
            _flush_bssid()
            cur_bssid = {
                "ssid": cur_ssid or "",
                "bssid": val,
                "channel": None,
                "band": None,
                "signal_pct": None,
                "signal_dbm": None,
                "radio": "",
            }
        elif cur_bssid is not None:
            if kl.startswith(("se", "signal")) and "%" in val:
                m = re.search(r"(\d+)", val)
                if m:
                    cur_bssid["signal_pct"] = int(m.group(1))
            elif kl.startswith(("tipo de radio", "radio type")):
                cur_bssid["radio"] = val
            elif kl.startswith(("banda", "band")):
                cur_bssid["band"] = val
            elif kl.startswith(("canal", "channel")):
                m = re.search(r"(\d+)", val)
                if m:
                    cur_bssid["channel"] = int(m.group(1))

    _flush_bssid()
    results.sort(key=lambda x: (-x["signal_pct"], x["ssid"]))
    return results


def parse_nmcli_wifi_output(text: str) -> list[dict[str, Any]]:
    """Parsea la salida de `nmcli -t -f IN-USE,SSID,BSSID,MODE,CHAN,FREQ,SIGNAL,SECURITY dev wifi list`."""
    results: list[dict[str, Any]] = []
    # En modo -t nmcli escapa los ':' internos (ej. en BSSID) como '\:'
    split_unescaped = re.compile(r"(?<!\\):")

    for line in (text or "").splitlines():
        if not line.strip():
            continue
        parts = [p.replace(r"\:", ":").strip() for p in split_unescaped.split(line)]
        if len(parts) < 8:
            continue
        in_use_s, ssid, bssid, _mode, chan_s, freq_s, sig_s, security = parts[:8]
        chan = int(chan_s) if chan_s.isdigit() else None
        freq_m = re.search(r"(\d+)", freq_s)
        freq = int(freq_m.group(1)) if freq_m else None
        sig = int(sig_s) if sig_s.isdigit() else 0
        results.append(
            _enrich_wifi_entry(
                {
                    "in_use": in_use_s == "*",
                    "ssid": ssid,
                    "bssid": bssid,
                    "channel": chan,
                    "freq_mhz": freq,
                    "signal_pct": sig,
                    "security": security or "Open",
                }
            )
        )
    results.sort(key=lambda x: (-x["signal_pct"], x["ssid"]))
    return results


def analyze_wifi_channels(networks: list[dict[str, Any]]) -> dict[str, Any]:
    """Calcula saturación por canal en 2.4 GHz / 5 GHz y recomienda el canal 2.4 GHz más limpio."""
    ch24: dict[int, int] = {}
    ch5: dict[int, int] = {}
    insecure_count = 0

    for n in networks:
        if n.get("security_level") in ("CRITICO", "MEDIO"):
            insecure_count += 1
        ch = n.get("channel")
        if not isinstance(ch, int):
            continue
        band = n.get("band") or ""
        if "2.4" in band or (1 <= ch <= 14):
            ch24[ch] = ch24.get(ch, 0) + 1
        else:
            ch5[ch] = ch5.get(ch, 0) + 1

    # Para 2.4 GHz calculamos interferencia solapada (+-2 canales) sobre los canales recomendados 1, 6, 11
    rec_24: int | None = None
    if ch24:
        best_score = 10**9
        for candidate in (1, 6, 11):
            overlap = sum(cnt for ch, cnt in ch24.items() if abs(ch - candidate) <= 2)
            if overlap < best_score:
                best_score = overlap
                rec_24 = candidate

    all_counts = {**{f"2.4G ch{k}": v for k, v in ch24.items()}, **{f"5G ch{k}": v for k, v in ch5.items()}}
    busiest = max(all_counts.items(), key=lambda kv: kv[1]) if all_counts else None

    return {
        "total_aps": len(networks),
        "unique_ssids": len({n["ssid"] for n in networks}),
        "channels_24": dict(sorted(ch24.items())),
        "channels_5": dict(sorted(ch5.items())),
        "recommended_24_channel": rec_24,
        "busiest_channel": f"{busiest[0]} ({busiest[1]} APs)" if busiest else None,
        "insecure_count": insecure_count,
    }


def _decode_os_output(raw: bytes) -> str:
    for enc in ("utf-8", "cp850", "cp1252", "latin-1"):
        try:
            return raw.decode(enc)
        except UnicodeDecodeError:
            continue
    return raw.decode("utf-8", errors="ignore")


async def scan_wifi_networks(timeout_sec: float = 10.0) -> dict[str, Any]:
    """Escanea redes Wi-Fi cercanas sin dependencias extra (Windows `netsh`, Linux `nmcli`)."""
    t0 = time.perf_counter()
    system = platform.system().lower()
    warnings: list[str] = []
    networks: list[dict[str, Any]] = []
    source = "none"

    if system == "windows":
        source = "netsh"
        try:
            proc = await asyncio.create_subprocess_exec(
                "netsh",
                "wlan",
                "show",
                "networks",
                "mode=bssid",
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            out_b, err_b = await asyncio.wait_for(proc.communicate(), timeout=timeout_sec)
            text = _decode_os_output(out_b + b"\n" + err_b)
            networks = parse_netsh_wifi_output(text)
            if not networks:
                warnings.append(
                    "No se detectaron redes Wi-Fi. Verifica que el adaptador Wi-Fi está encendido y los servicios de ubicación de Windows habilitados."
                )
        except Exception as exc:
            warnings.append(f"Error ejecutando netsh wlan: {exc}")
    else:
        nmcli = shutil.which("nmcli")
        if nmcli:
            source = "nmcli"
            try:
                proc = await asyncio.create_subprocess_exec(
                    nmcli,
                    "-t",
                    "-f",
                    "IN-USE,SSID,BSSID,MODE,CHAN,FREQ,SIGNAL,SECURITY",
                    "dev",
                    "wifi",
                    "list",
                    "--rescan",
                    "auto",
                    stdout=asyncio.subprocess.PIPE,
                    stderr=asyncio.subprocess.PIPE,
                )
                out_b, err_b = await asyncio.wait_for(proc.communicate(), timeout=timeout_sec)
                text = _decode_os_output(out_b)
                networks = parse_nmcli_wifi_output(text)
                if not networks:
                    err_txt = _decode_os_output(err_b).strip()
                    warnings.append(err_txt or "No se detectaron adaptadores o redes Wi-Fi activas mediante nmcli.")
            except Exception as exc:
                warnings.append(f"Error ejecutando nmcli: {exc}")
        else:
            warnings.append("No se encontró `nmcli` (NetworkManager) ni adaptador Wi-Fi disponible en este equipo Linux.")

    summary = analyze_wifi_channels(networks)
    return {
        "source": source,
        "duration_ms": round((time.perf_counter() - t0) * 1000.0, 1),
        "networks": networks,
        "summary": summary,
        "warnings": warnings,
    }
