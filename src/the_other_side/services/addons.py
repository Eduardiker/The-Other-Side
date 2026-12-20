"""Centro de descargas y complementos opcionales bajo demanda para mantener el .exe ligero."""

from __future__ import annotations

import csv
import io
import json
import os
import platform
import re
import shutil
import webbrowser
from collections.abc import Callable
from pathlib import Path
from typing import Any

from the_other_side import __version__
from the_other_side.config import get_cache_dir
from the_other_side.services.http_utils import http_download_file, http_get_json, http_get_text
from the_other_side.services.l2_capture import is_npcap_installed
from the_other_side.services.mac_oui import mac_oui_service

GITHUB_LATEST_RELEASE_API = "https://api.github.com/repos/Eduardiker/The-Other-Side/releases/latest"
IANA_PORTS_CSV_URL = "https://www.iana.org/assignments/service-names-port-numbers/service-names-port-numbers.csv"
NPCAP_DOWNLOAD_PAGE = "https://npcap.com/#download"


def get_iana_ports_path() -> Path:
    return get_cache_dir() / "iana_ports.json"


def load_iana_ports_cache() -> dict[int, str]:
    path = get_iana_ports_path()
    if not path.exists():
        return {}
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
        return {int(k): str(v) for k, v in raw.items()}
    except Exception:
        return {}


def get_addons_status() -> dict[str, Any]:
    oui = mac_oui_service.stats()
    iana = load_iana_ports_cache()
    system = platform.system().lower()
    return {
        "os_name": platform.system(),
        "cache_dir": str(get_cache_dir()),
        "oui_builtin_count": oui["builtin_count"],
        "oui_cached_count": oui["cached_count"],
        "iana_ports_count": len(iana),
        "npcap_installed": is_npcap_installed() if system == "windows" else None,
        "ethtool_installed": bool(shutil.which("ethtool")) if system == "linux" else None,
        "lldpctl_installed": bool(shutil.which("lldpctl")) if system == "linux" else None,
    }


async def sync_iana_ports_database() -> dict[str, Any]:
    """Descarga el catálogo oficial de puertos TCP de IANA para enriquecer el escáner offline."""
    status, text = await http_get_text(IANA_PORTS_CSV_URL, timeout=35.0)
    if status != 200:
        raise RuntimeError(f"IANA devolvió HTTP {status}")

    reader = csv.DictReader(io.StringIO(text))
    ports: dict[str, str] = {}
    for row in reader:
        proto = (row.get("Transport Protocol") or "").strip().lower()
        port_raw = (row.get("Port Number") or "").strip()
        name = (row.get("Service Name") or "").strip()
        desc = (row.get("Description") or "").strip()
        if proto != "tcp" or not port_raw.isdigit() or not name:
            continue
        if port_raw not in ports:
            label = f"{name} ({desc[:48]})" if desc and desc.lower() != name.lower() else name
            ports[port_raw] = label

    dest = get_iana_ports_path()
    dest.write_text(json.dumps(ports, ensure_ascii=False), encoding="utf-8")
    return {
        "imported": len(ports),
        "path": str(dest),
        "source_url": IANA_PORTS_CSV_URL,
    }


async def find_latest_npcap_installer_url() -> str | None:
    """Detecta la URL oficial del instalador más reciente de Npcap desde npcap.com."""
    try:
        status, html = await http_get_text("https://npcap.com/", timeout=10.0)
        if status != 200:
            return None
        m_abs = re.search(r"https://npcap\.com/dist/npcap-[0-9.]+\.exe", html, re.IGNORECASE)
        if m_abs:
            return m_abs.group(0)
        m_rel = re.search(r"(?:/)?dist/npcap-[0-9.]+\.exe", html, re.IGNORECASE)
        if m_rel:
            rel = m_rel.group(0).lstrip("/")
            return f"https://npcap.com/{rel}"
    except Exception:
        pass
    return None


async def download_and_launch_npcap(
    launch: bool = True,
    on_progress: Callable[[int, int | None], None] | None = None,
) -> dict[str, Any]:
    """Descarga el instalador oficial de Npcap y (en Windows) lo abre automáticamente."""
    url = await find_latest_npcap_installer_url()
    if not url:
        try:
            webbrowser.open(NPCAP_DOWNLOAD_PAGE)
        except Exception:
            pass
        return {
            "downloaded": False,
            "launched": False,
            "path": None,
            "url": NPCAP_DOWNLOAD_PAGE,
            "message": f"No se pudo localizar el enlace directo. Se abrió {NPCAP_DOWNLOAD_PAGE} en tu navegador.",
        }

    filename = url.rsplit("/", 1)[-1]
    dest = get_cache_dir() / "downloads" / filename
    await http_download_file(url, dest, timeout=60.0, on_progress=on_progress)

    launched = False
    if launch and os.name == "nt":
        try:
            os.startfile(str(dest))  # type: ignore[attr-defined]
            launched = True
        except Exception:
            launched = False

    msg = (
        f"Instalador oficial descargado y abierto ({dest}). Completa el asistente y vuelve a probar LLDP/CDP."
        if launched
        else f"Instalador oficial de Npcap descargado en: {dest}"
    )
    return {
        "downloaded": True,
        "launched": launched,
        "path": str(dest),
        "url": url,
        "message": msg,
    }


async def check_latest_github_release() -> dict[str, Any]:
    """Consulta la última Release publicada en GitHub para comprobar si hay nueva versión."""
    status, data = await http_get_json(GITHUB_LATEST_RELEASE_API, timeout=10.0)
    if status != 200 or not isinstance(data, dict):
        raise RuntimeError(f"GitHub API devolvió HTTP {status}")

    tag = str(data.get("tag_name") or "")
    html_url = str(data.get("html_url") or "")
    assets = data.get("assets") or []

    wanted = "TheOtherSide-windows-x64.exe" if os.name == "nt" else "TheOtherSide-linux-x64"
    asset_url = None
    asset_name = None
    asset_size = None
    for a in assets:
        if isinstance(a, dict) and a.get("name") == wanted:
            asset_name = str(a.get("name"))
            asset_url = str(a.get("browser_download_url"))
            asset_size = a.get("size")
            break

    return {
        "current_version": f"v{__version__}",
        "latest_tag": tag,
        "release_url": html_url,
        "asset_name": asset_name,
        "asset_url": asset_url,
        "asset_size": asset_size,
    }


async def download_release_asset(
    asset_url: str,
    asset_name: str,
    dest_dir: Path | None = None,
    on_progress: Callable[[int, int | None], None] | None = None,
) -> Path:
    target_dir = dest_dir or Path.cwd()
    dest = target_dir / asset_name
    if dest.exists():
        stem = dest.stem
        suffix = dest.suffix
        dest = target_dir / f"{stem}-new{suffix}"
    await http_download_file(asset_url, dest, timeout=120.0, on_progress=on_progress)
    if os.name != "nt":
        try:
            dest.chmod(0o755)
        except Exception:
            pass
    return dest.resolve()
