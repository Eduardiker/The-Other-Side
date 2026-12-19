"""Resolución de direcciones MAC a fabricante (OUI): caché SQLite + base local + APIs online."""

from __future__ import annotations

import asyncio
import csv
import io
import json
import re
import sqlite3
import time
from pathlib import Path

import httpx

from the_other_side.config import BUILTIN_OUI_PATH, HTTP_TIMEOUT_SECONDS, get_oui_db_path
from the_other_side.models import MacLookupResult

MAC_HEX_RE = re.compile(r"[^0-9A-Fa-f]")

# MACs reservadas de protocolos L2 / redundancia
SPECIAL_MACS: dict[str, tuple[str, str]] = {
    "FF:FF:FF:FF:FF:FF": ("Broadcast Ethernet (L2)", "Trama de difusión a toda la VLAN"),
    "01:80:C2:00:00:0E": ("IEEE 802.1AB LLDP", "Protocolo de descubrimiento de vecinos (switch/AP)"),
    "01:80:C2:00:00:00": ("IEEE 802.1D STP / RSTP", "Spanning Tree Protocol (puente/switch)"),
    "01:80:C2:00:00:02": ("IEEE 802.3ad LACP / Slow Protocols", "Agregación de enlaces (Port-Channel)"),
    "01:80:C2:00:00:03": ("IEEE 802.1X PAE", "Autenticación de puerto NAC/802.1X"),
    "01:00:0C:CC:CC:CC": ("Cisco CDP / VTP / UDLD / DTP", "Protocolo propietario de switch Cisco"),
    "01:00:0C:CC:CC:CD": ("Cisco PVST+", "Spanning Tree por VLAN de Cisco"),
}

# Pistas heurísticas de tipo de dispositivo según el nombre del fabricante
VENDOR_HINTS: list[tuple[tuple[str, ...], str]] = [
    (("cisco", "juniper", "aruba", "arista", "extreme", "mikrotik", "routerboard", "ubiquiti", "h3c", "ruckus", "zyxel", "netgear", "tp-link", "d-link", "meraki", "fortinet", "palo alto", "watchguard", "check point"), "Equipo de red (Switch / Router / AP / Firewall)"),
    (("yealink", "polycom", "poly", "grandstream", "avaya", "mitel", "aastra", "snom"), "Teléfono IP / VoIP"),
    (("axis", "hikvision", "dahua", "hanwha", "bosch", "vivotek"), "Cámara IP / Videovigilancia CCTV"),
    (("brother", "xerox", "ricoh", "epson", "zebra", "lexmark", "kyocera", "konica"), "Impresora / Etiquetadora de red"),
    (("apc", "schneider", "eaton", "vertiv", "liebert"), "SAI / UPS / PDU gestionada"),
    (("vmware", "qemu", "virtualbox", "parallels", "xensource", "hyper-v"), "Máquina Virtual / Hipervisor"),
    (("synology", "qnap", "netapp", "super micro", "supermicro"), "Servidor / Almacenamiento NAS"),
    (("siemens", "rockwell", "allen-bradley", "advantech", "moxa"), "Equipo Industrial / PLC / OT"),
    (("raspberry pi", "espressif"), "SBC / Dispositivo IoT"),
]


def normalize_mac(raw: str) -> tuple[str | None, str | None]:
    """Normaliza cualquier formato de MAC (AA:BB:CC:DD:EE:FF, aaaa.bbbb.cccc, AA-BB-CC...).

    También acepta un prefijo OUI de 6 caracteres hexadecimales (3 octetos).
    Devuelve (mac_normalizada, prefijo_oui) o (None, None) si es inválida.
    """
    cleaned = MAC_HEX_RE.sub("", raw or "").upper()
    if len(cleaned) == 12:
        octets = [cleaned[i : i + 2] for i in range(0, 12, 2)]
        mac = ":".join(octets)
        oui = ":".join(octets[:3])
        return mac, oui
    if len(cleaned) == 6:
        octets = [cleaned[i : i + 2] for i in range(0, 6, 2)]
        oui = ":".join(octets)
        return f"{oui}:00:00:00", oui
    return None, None


def infer_device_hint(vendor: str) -> str | None:
    low = vendor.lower()
    for keywords, hint in VENDOR_HINTS:
        if any(k in low for k in keywords):
            return hint
    return None


class MacOuiService:
    """Servicio de resolución MAC/OUI con caché SQLite persistente y consulta online opcional."""

    def __init__(self, db_path: Path | None = None, builtin_path: Path | None = None) -> None:
        self.db_path = db_path or get_oui_db_path()
        self.builtin_path = builtin_path or BUILTIN_OUI_PATH
        self._builtin: dict[str, str] = self._load_builtin()
        self._init_db()

    def _load_builtin(self) -> dict[str, str]:
        if not self.builtin_path.exists():
            return {}
        try:
            data = json.loads(self.builtin_path.read_text(encoding="utf-8"))
            return {k.upper(): v for k, v in data.items()}
        except Exception:
            return {}

    def _init_db(self) -> None:
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        with sqlite3.connect(self.db_path) as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS oui_cache (
                    oui_prefix TEXT PRIMARY KEY,
                    vendor TEXT NOT NULL,
                    source TEXT NOT NULL,
                    updated_at REAL NOT NULL
                )
                """
            )
            conn.commit()

    def stats(self) -> dict[str, int]:
        with sqlite3.connect(self.db_path) as conn:
            row = conn.execute("SELECT COUNT(*) FROM oui_cache").fetchone()
            cached = int(row[0]) if row else 0
        return {
            "cached_count": cached,
            "builtin_count": len(self._builtin),
        }

    def _get_cached(self, oui_prefix: str) -> str | None:
        with sqlite3.connect(self.db_path) as conn:
            row = conn.execute(
                "SELECT vendor FROM oui_cache WHERE oui_prefix = ?",
                (oui_prefix,),
            ).fetchone()
            return str(row[0]) if row else None

    def _save_cache(self, oui_prefix: str, vendor: str, source: str) -> None:
        with sqlite3.connect(self.db_path) as conn:
            conn.execute(
                """
                INSERT INTO oui_cache (oui_prefix, vendor, source, updated_at)
                VALUES (?, ?, ?, ?)
                ON CONFLICT(oui_prefix) DO UPDATE SET
                    vendor = excluded.vendor,
                    source = excluded.source,
                    updated_at = excluded.updated_at
                """,
                (oui_prefix, vendor, source, time.time()),
            )
            conn.commit()

    def _check_special_mac(self, mac: str) -> tuple[str, str] | None:
        if mac in SPECIAL_MACS:
            return SPECIAL_MACS[mac]
        if mac.startswith("00:00:5E:00:01:"):
            vrid = int(mac.split(":")[-1], 16)
            return (f"VRRP Virtual Router (VRID {vrid})", "Gateway redundante VRRP (RFC 5798)")
        if mac.startswith("00:00:0C:07:AC:"):
            group = int(mac.split(":")[-1], 16)
            return (f"Cisco HSRP v1 (Grupo {group})", "Gateway redundante Cisco HSRP")
        if mac.startswith("00:00:0C:9F:F"):
            return ("Cisco HSRP v2", "Gateway redundante Cisco HSRP v2")
        if mac.startswith("01:00:5E:"):
            return ("IPv4 Multicast (RFC 1112)", "Dirección MAC multicast IPv4")
        if mac.startswith("33:33:"):
            return ("IPv6 Multicast / Neighbor Discovery", "Dirección MAC multicast IPv6")
        return None

    async def _query_online(self, mac: str, oui_prefix: str) -> str | None:
        """Consulta el fabricante en APIs públicas de OUI con fallback."""
        headers = {"User-Agent": "The-Other-Side-NetDiag/0.1"}
        timeout = httpx.Timeout(HTTP_TIMEOUT_SECONDS)
        async with httpx.AsyncClient(timeout=timeout, headers=headers, follow_redirects=True) as client:
            # 1) api.maclookup.app (JSON estructurado, sin API key para consultas moderadas)
            try:
                resp = await client.get(f"https://api.maclookup.app/v2/macs/{oui_prefix}")
                if resp.status_code == 200:
                    payload = resp.json()
                    company = (payload.get("company") or "").strip()
                    if payload.get("found") and company:
                        return company
            except Exception:
                pass

            # 2) Fallback: api.macvendors.com (texto plano)
            try:
                resp = await client.get(f"https://api.macvendors.com/{mac}")
                if resp.status_code == 200:
                    vendor = resp.text.strip()
                    if vendor and "errors" not in vendor.lower() and "not found" not in vendor.lower():
                        return vendor
            except Exception:
                pass

        return None

    def lookup_sync_offline(self, raw_mac: str) -> MacLookupResult:
        """Resolución instantánea sin red (especiales + caché SQLite + base integrada)."""
        mac, oui = normalize_mac(raw_mac)
        if not mac or not oui:
            return MacLookupResult(
                query=raw_mac,
                mac="",
                oui_prefix="",
                vendor="MAC inválida",
                source="unknown",
                is_valid=False,
                notes=["Formato esperado: AA:BB:CC:DD:EE:FF, AA-BB-CC-DD-EE-FF, aaaa.bbbb.cccc o prefijo OUI de 6 dígitos hex."],
            )

        first_octet = int(mac.split(":")[0], 16)
        is_multicast = bool(first_octet & 0x01)
        is_laa = bool(first_octet & 0x02)
        notes: list[str] = []

        if is_multicast:
            notes.append("Bit Multicast activo (trama de grupo o protocolo de red).")
        if is_laa and not is_multicast:
            notes.append(
                "MAC administrada localmente (LAA): suele ser una MAC aleatoria de móvil/portátil, "
                "una interfaz virtual/contenedor o una MAC clonada."
            )

        special = self._check_special_mac(mac)
        if special:
            vendor, hint = special
            notes.append(hint)
            return MacLookupResult(
                query=raw_mac,
                mac=mac,
                oui_prefix=oui,
                vendor=vendor,
                source="special",
                is_multicast=is_multicast,
                is_locally_administered=is_laa,
                device_hint=hint,
                notes=notes,
            )

        cached = self._get_cached(oui)
        if cached:
            return MacLookupResult(
                query=raw_mac,
                mac=mac,
                oui_prefix=oui,
                vendor=cached,
                source="cache",
                is_multicast=is_multicast,
                is_locally_administered=is_laa,
                device_hint=infer_device_hint(cached),
                notes=notes,
            )

        builtin = self._builtin.get(oui)
        if builtin:
            return MacLookupResult(
                query=raw_mac,
                mac=mac,
                oui_prefix=oui,
                vendor=builtin,
                source="builtin",
                is_multicast=is_multicast,
                is_locally_administered=is_laa,
                device_hint=infer_device_hint(builtin),
                notes=notes,
            )

        return MacLookupResult(
            query=raw_mac,
            mac=mac,
            oui_prefix=oui,
            vendor="Desconocido (LAA / privada)" if is_laa else "Desconocido",
            source="unknown",
            is_multicast=is_multicast,
            is_locally_administered=is_laa,
            notes=notes,
        )

    async def lookup(self, raw_mac: str, allow_online: bool = True) -> MacLookupResult:
        """Resuelve fabricante por MAC usando caché/base local y consulta en internet si falta."""
        result = self.lookup_sync_offline(raw_mac)
        if not result.is_valid or result.source != "unknown":
            return result

        # Las MAC aleatorias/LAA no pertenecen a ningún fabricante IEEE
        if result.is_locally_administered or result.is_multicast:
            return result

        if allow_online:
            vendor = await self._query_online(result.mac, result.oui_prefix)
            if vendor:
                self._save_cache(result.oui_prefix, vendor, "online")
                result.vendor = vendor
                result.source = "online"
                result.device_hint = infer_device_hint(vendor)

        return result

    async def lookup_many(self, macs: list[str], allow_online: bool = True) -> list[MacLookupResult]:
        """Resuelve un lote de MACs limitando concurrencia hacia internet."""
        sem = asyncio.Semaphore(4)

        async def _one(m: str) -> MacLookupResult:
            offline = self.lookup_sync_offline(m)
            if not allow_online or offline.source != "unknown" or offline.is_locally_administered:
                return offline
            async with sem:
                return await self.lookup(m, allow_online=True)

        return await asyncio.gather(*[_one(m) for m in macs])

    async def sync_ieee_oui_database(self) -> dict[str, int | str]:
        """Descarga la tabla oficial MA-L (OUI) del IEEE y la guarda en SQLite para uso 100% offline."""
        url = "https://standards-oui.ieee.org/oui/oui.csv"
        timeout = httpx.Timeout(30.0)
        headers = {"User-Agent": "The-Other-Side-NetDiag/0.1"}

        async with httpx.AsyncClient(timeout=timeout, headers=headers, follow_redirects=True) as client:
            resp = await client.get(url)
            resp.raise_for_status()
            text = resp.text

        reader = csv.DictReader(io.StringIO(text))
        rows: list[tuple[str, str, str, float]] = []
        now = time.time()
        for row in reader:
            assignment = (row.get("Assignment") or "").strip().upper()
            org = (row.get("Organization Name") or "").strip()
            if len(assignment) == 6 and org:
                prefix = f"{assignment[0:2]}:{assignment[2:4]}:{assignment[4:6]}"
                rows.append((prefix, org, "ieee_csv", now))

        with sqlite3.connect(self.db_path) as conn:
            conn.executemany(
                """
                INSERT INTO oui_cache (oui_prefix, vendor, source, updated_at)
                VALUES (?, ?, ?, ?)
                ON CONFLICT(oui_prefix) DO UPDATE SET
                    vendor = excluded.vendor,
                    source = excluded.source,
                    updated_at = excluded.updated_at
                """,
                rows,
            )
            conn.commit()

        return {
            "imported": len(rows),
            "source_url": url,
            "db_path": str(self.db_path),
        }


# Instancia compartida por defecto
mac_oui_service = MacOuiService()
