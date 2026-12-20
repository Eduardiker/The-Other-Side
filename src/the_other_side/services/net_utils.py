"""Utilidades adicionales de infraestructura: calculadora CIDR/subredes, inspector HTTP/TLS y Link-Flap."""

from __future__ import annotations

import asyncio
import datetime
import ipaddress
import re
import socket
import ssl
import time
import urllib.parse
from typing import Any

from the_other_side.services.interfaces import list_interfaces
from the_other_side.services.latency import ping_once, sanitize_target

HTML_TITLE_RE = re.compile(r"<title[^>]*>(.*?)</title>", re.IGNORECASE | re.DOTALL)


def calculate_subnet(cidr_or_ip_mask: str, split_prefix: int | None = None) -> dict[str, Any]:
    """Calcula red, broadcast, máscara, wildcard (ACL/OSPF), rango utilizable y división en subredes."""
    raw = (cidr_or_ip_mask or "").strip()
    if not raw:
        raise ValueError("Introduce una red en formato CIDR (ej. 192.168.10.45/26) o 'IP MÁSCARA'.")

    parts = raw.split()
    if len(parts) == 2 and "/" not in raw:
        iface = ipaddress.IPv4Interface(f"{parts[0]}/{parts[1]}")
    else:
        iface = ipaddress.IPv4Interface(raw)

    net = iface.network
    prefix = net.prefixlen
    num_addrs = net.num_addresses
    if prefix == 32:
        first_usable = str(net.network_address)
        last_usable = str(net.network_address)
        usable_hosts = 1
    elif prefix == 31:
        # RFC 3021 point-to-point links
        first_usable = str(net.network_address)
        last_usable = str(net.broadcast_address)
        usable_hosts = 2
    else:
        first_usable = str(ipaddress.IPv4Address(int(net.network_address) + 1))
        last_usable = str(ipaddress.IPv4Address(int(net.broadcast_address) - 1))
        usable_hosts = max(0, num_addrs - 2)

    ip_obj = iface.ip
    if ip_obj.is_loopback:
        scope = "Loopback (127.0.0.0/8)"
    elif ip_obj.is_link_local:
        scope = "Link-Local / APIPA (169.254.0.0/16)"
    elif ip_obj in ipaddress.IPv4Network("100.64.0.0/10"):
        scope = "CGNAT / Carrier-Grade NAT (RFC 6598)"
    elif ip_obj.is_private:
        scope = "Privada (RFC 1918)"
    elif ip_obj.is_multicast:
        scope = "Multicast"
    else:
        scope = "Pública"

    subnets: list[dict[str, str]] = []
    if split_prefix is not None:
        if split_prefix <= prefix or split_prefix > 32:
            raise ValueError(f"El nuevo prefijo /{split_prefix} debe ser mayor que /{prefix} y <= 32.")
        for idx, sn in enumerate(net.subnets(new_prefix=split_prefix)):
            if idx >= 32:
                break
            sn_first = str(sn.network_address) if split_prefix >= 31 else str(ipaddress.IPv4Address(int(sn.network_address) + 1))
            sn_last = str(sn.broadcast_address) if split_prefix >= 31 else str(ipaddress.IPv4Address(int(sn.broadcast_address) - 1))
            subnets.append(
                {
                    "cidr": str(sn),
                    "range": f"{sn_first} - {sn_last}",
                    "broadcast": str(sn.broadcast_address),
                }
            )

    mask_bin = ".".join(f"{b:08b}" for b in net.netmask.packed)
    return {
        "input": raw,
        "ip": str(ip_obj),
        "cidr": str(net),
        "network": str(net.network_address),
        "broadcast": str(net.broadcast_address),
        "netmask": str(net.netmask),
        "wildcard": str(net.hostmask),
        "prefix": prefix,
        "first_usable": first_usable,
        "last_usable": last_usable,
        "usable_hosts": usable_hosts,
        "total_addresses": num_addrs,
        "scope": scope,
        "mask_binary": mask_bin,
        "subnets": subnets,
    }


def _parse_x509_name(tuples: tuple[Any, ...]) -> dict[str, str]:
    out: dict[str, str] = {}
    for rdn in tuples:
        for k, v in rdn:
            out[str(k)] = str(v)
    return out


def _sync_inspect_http_tls(raw_target: str, timeout: float = 5.0) -> dict[str, Any]:
    target = raw_target.strip()
    if not target:
        raise ValueError("Introduce una URL o host (ej. https://google.com o 192.168.1.1:8443).")

    if "://" not in target:
        url = f"https://{target}"
    else:
        url = target

    parsed = urllib.parse.urlparse(url)
    scheme = (parsed.scheme or "https").lower()
    host = parsed.hostname or ""
    if not host:
        raise ValueError("Host inválido.")
    port = parsed.port or (443 if scheme == "https" else 80)
    path = parsed.path or "/"
    if parsed.query:
        path = f"{path}?{parsed.query}"

    result: dict[str, Any] = {
        "url": url,
        "scheme": scheme,
        "host": host,
        "port": port,
        "resolved_ip": None,
        "dns_ms": None,
        "tcp_ms": None,
        "tls_ms": None,
        "ttfb_ms": None,
        "status_code": None,
        "status_text": None,
        "server": None,
        "location": None,
        "http_title": None,
        "tls_version": None,
        "tls_cipher": None,
        "cert_verified": None,
        "cert_cn": None,
        "cert_issuer": None,
        "cert_not_before": None,
        "cert_not_after": None,
        "cert_days_left": None,
        "cert_sans": [],
        "error": None,
    }

    # 1) DNS
    t0 = time.perf_counter()
    try:
        ip = socket.gethostbyname(host)
        result["resolved_ip"] = ip
        result["dns_ms"] = round((time.perf_counter() - t0) * 1000.0, 2)
    except Exception as exc:
        result["error"] = f"Error DNS: {exc}"
        return result

    # 2) TCP
    t1 = time.perf_counter()
    try:
        raw_sock = socket.create_connection((ip, port), timeout=timeout)
        result["tcp_ms"] = round((time.perf_counter() - t1) * 1000.0, 2)
    except Exception as exc:
        result["error"] = f"Error TCP hacia {ip}:{port}: {exc}"
        return result

    sock: socket.socket = raw_sock
    try:
        # 3) TLS handshake + certificado (primero validado; si autofirmado, reintenta sin verificar para mostrar datos)
        if scheme == "https":
            t2 = time.perf_counter()
            cert: dict[str, Any] | None = None
            verified = True
            try:
                ctx = ssl.create_default_context()
                sock = ctx.wrap_socket(raw_sock, server_hostname=host)
                cert = sock.getpeercert()
            except ssl.SSLCertVerificationError as verr:
                verified = False
                result["error"] = f"Certificado no verificado ({verr.verify_message})"
                try:
                    raw_sock.close()
                except Exception:
                    pass
                raw_sock2 = socket.create_connection((ip, port), timeout=timeout)
                ctx_noverify = ssl.create_default_context()
                ctx_noverify.check_hostname = False
                ctx_noverify.verify_mode = ssl.CERT_NONE
                sock = ctx_noverify.wrap_socket(raw_sock2, server_hostname=host)
                cert = sock.getpeercert()

            result["tls_ms"] = round((time.perf_counter() - t2) * 1000.0, 2)
            result["cert_verified"] = verified
            result["tls_version"] = sock.version()  # type: ignore[attr-defined]
            cipher = sock.cipher()  # type: ignore[attr-defined]
            if cipher:
                result["tls_cipher"] = cipher[0]

            if cert:
                subj = _parse_x509_name(cert.get("subject", ()))
                iss = _parse_x509_name(cert.get("issuer", ()))
                result["cert_cn"] = subj.get("commonName") or subj.get("organizationName")
                result["cert_issuer"] = iss.get("organizationName") or iss.get("commonName")
                result["cert_not_before"] = cert.get("notBefore")
                result["cert_not_after"] = cert.get("notAfter")
                result["cert_sans"] = [v for k, v in cert.get("subjectAltName", ()) if k == "DNS"][:10]
                if cert.get("notAfter"):
                    try:
                        exp_dt = datetime.datetime.strptime(cert["notAfter"], "%b %d %H:%M:%S %Y %Z").replace(
                            tzinfo=datetime.timezone.utc
                        )
                        delta = exp_dt - datetime.datetime.now(datetime.timezone.utc)
                        result["cert_days_left"] = delta.days
                    except Exception:
                        pass

        # 4) Petición HTTP ligera y TTFB
        t3 = time.perf_counter()
        req = (
            f"GET {path} HTTP/1.1\r\n"
            f"Host: {host}\r\n"
            f"User-Agent: The-Other-Side/0.3\r\n"
            f"Connection: close\r\n\r\n"
        ).encode("ascii", errors="ignore")
        sock.sendall(req)
        chunks: list[bytes] = []
        first_byte_ms: float | None = None
        while sum(len(c) for c in chunks) < 16384:
            try:
                data = sock.recv(4096)
            except socket.timeout:
                break
            if not data:
                break
            if first_byte_ms is None:
                first_byte_ms = round((time.perf_counter() - t3) * 1000.0, 2)
            chunks.append(data)

        result["ttfb_ms"] = first_byte_ms
        raw_http = b"".join(chunks).decode("utf-8", errors="replace")
        head, _, body = raw_http.partition("\r\n\r\n")
        head_lines = head.splitlines()
        if head_lines:
            parts = head_lines[0].split(" ", 2)
            if len(parts) >= 2 and parts[1].isdigit():
                result["status_code"] = int(parts[1])
                result["status_text"] = parts[2] if len(parts) >= 3 else ""
        for line in head_lines[1:]:
            if ":" not in line:
                continue
            k, v = line.split(":", 1)
            kl = k.strip().lower()
            if kl == "server" and not result["server"]:
                result["server"] = v.strip()
            elif kl == "location" and not result["location"]:
                result["location"] = v.strip()

        title_m = HTML_TITLE_RE.search(body)
        if title_m:
            result["http_title"] = re.sub(r"\s+", " ", title_m.group(1)).strip()[:100]
    except Exception as exc:
        if not result["error"]:
            result["error"] = str(exc)
    finally:
        try:
            sock.close()
        except Exception:
            pass

    return result


async def inspect_http_tls(raw_target: str, timeout: float = 5.0) -> dict[str, Any]:
    """Inspecciona tiempos HTTP/HTTPS y metadatos/caducidad de certificado SSL/TLS."""
    return await asyncio.to_thread(_sync_inspect_http_tls, raw_target, timeout)


async def multi_ping_round(targets: list[str], timeout_sec: float = 1.2) -> list[dict[str, Any]]:
    """Lanza una ronda simultánea de ping contra múltiples objetivos (ej. GW + DNS + 1.1.1.1)."""
    clean_targets = [sanitize_target(t) for t in targets if t.strip()][:8]

    async def _one(t: str) -> dict[str, Any]:
        ok, rtt, ttl, ip, err = await ping_once(t, timeout_sec=timeout_sec)
        return {
            "target": t,
            "success": ok,
            "rtt_ms": rtt,
            "ttl": ttl,
            "responder_ip": ip,
            "error": err,
        }

    return list(await asyncio.gather(*[_one(t) for t in clean_targets]))


def snapshot_link_state(interface: str) -> dict[str, Any] | None:
    """Captura una instantánea ligera del estado físico y contadores de error de una interfaz."""
    for nic in list_interfaces():
        if nic.name == interface:
            return {
                "timestamp": datetime.datetime.now().strftime("%H:%M:%S"),
                "interface": nic.name,
                "is_up": nic.is_up,
                "speed_mbps": nic.speed_mbps,
                "duplex": nic.duplex,
                "rx_errors": nic.rx_errors,
                "tx_errors": nic.tx_errors,
                "rx_drops": nic.rx_drops,
                "tx_drops": nic.tx_drops,
            }
    return None
