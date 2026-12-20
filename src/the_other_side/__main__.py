"""Punto de entrada principal de The Other Side (modo 100% terminal por defecto)."""

from __future__ import annotations

import argparse
import os
import sys
import threading
import time
import webbrowser

from the_other_side.cli import start_terminal_app
from the_other_side.config import DEFAULT_HOST, DEFAULT_PORT


def _configure_console_utf8() -> None:
    """Asegura salida UTF-8 y título limpio en Windows CMD al abrir el .exe con doble clic."""
    if os.name == "nt":
        try:
            import ctypes

            kernel32 = ctypes.windll.kernel32
            kernel32.SetConsoleOutputCP(65001)
            kernel32.SetConsoleCP(65001)
            kernel32.SetConsoleTitleW("The Other Side - Diagnostico de Red")
        except Exception:
            pass
    for stream in (sys.stdout, sys.stderr):
        try:
            if hasattr(stream, "reconfigure"):
                stream.reconfigure(encoding="utf-8", errors="replace")
        except Exception:
            pass


def _open_browser_later(url: str) -> None:
    time.sleep(1.0)
    try:
        webbrowser.open(url)
    except Exception:
        pass


def main() -> None:
    _configure_console_utf8()

    parser = argparse.ArgumentParser(
        prog="the-other-side",
        description=(
            "The Other Side — Herramienta interactiva en terminal de diagnóstico de red en campo "
            "(Auto-Test, Cable TDR, LLDP/CDP, MAC/OUI, ARP, Ping/MTR, SNMP L2, Puertos TCP, DNS y WoL)."
        ),
    )
    parser.add_argument(
        "--web",
        action="store_true",
        help="Opcional: iniciar el panel web local en lugar del modo terminal interactivo.",
    )
    parser.add_argument("--host", default=DEFAULT_HOST, help=f"Dirección de escucha para --web (por defecto: {DEFAULT_HOST})")
    parser.add_argument("--port", type=int, default=DEFAULT_PORT, help=f"Puerto HTTP para --web (por defecto: {DEFAULT_PORT})")
    parser.add_argument("--no-browser", action="store_true", help="Con --web, no abrir automáticamente el navegador.")
    args = parser.parse_args()

    if args.web:
        try:
            import uvicorn
        except ImportError:
            print(
                "El modo --web requiere dependencias opcionales. Instálalas con: pip install -e '.[web]'",
                file=sys.stderr,
            )
            sys.exit(1)

        url = f"http://{args.host}:{args.port}"
        if not args.no_browser:
            threading.Thread(target=_open_browser_later, args=(url,), daemon=True).start()
        uvicorn.run("the_other_side.api.app:app", host=args.host, port=args.port, log_level="info")
        return

    # Modo por defecto: 100% terminal interactiva (CMD / PowerShell / bash)
    try:
        start_terminal_app()
    except Exception as exc:
        print(f"\nError inesperado al ejecutar The Other Side: {exc}", file=sys.stderr)
        if getattr(sys, "frozen", False) and sys.stdin and sys.stdin.isatty():
            try:
                input("\nPulsa Enter para cerrar...")
            except EOFError:
                pass
        sys.exit(1)


if __name__ == "__main__":
    main()
