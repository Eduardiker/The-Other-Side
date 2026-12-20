"""Configuración global de rutas, caché y tiempos de espera (compatible con PyInstaller)."""

from __future__ import annotations

import os
import sys
from pathlib import Path


def _resolve_package_dir() -> Path:
    meipass = getattr(sys, "_MEIPASS", None)
    if meipass:
        bundled = Path(meipass) / "the_other_side"
        if bundled.exists():
            return bundled
    return Path(__file__).resolve().parent


PACKAGE_DIR = _resolve_package_dir()
DATA_DIR = PACKAGE_DIR / "data"
WEB_DIR = PACKAGE_DIR / "web"
BUILTIN_OUI_PATH = DATA_DIR / "oui_builtin.json"


def get_cache_dir() -> Path:
    """Devuelve el directorio de caché persistente del usuario (Windows y Linux)."""
    env_override = os.environ.get("THE_OTHER_SIDE_CACHE_DIR")
    if env_override:
        path = Path(env_override)
    elif os.name == "nt":
        base = Path(os.environ.get("LOCALAPPDATA", Path.home() / "AppData" / "Local"))
        path = base / "TheOtherSide"
    else:
        base = Path(os.environ.get("XDG_CACHE_HOME", Path.home() / ".cache"))
        path = base / "the-other-side"
    path.mkdir(parents=True, exist_ok=True)
    return path


def get_oui_db_path() -> Path:
    return get_cache_dir() / "oui_cache.db"


DEFAULT_HOST = "127.0.0.1"
DEFAULT_PORT = 8765
HTTP_TIMEOUT_SECONDS = 5.0
