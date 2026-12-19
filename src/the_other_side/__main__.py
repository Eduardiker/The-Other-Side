"""Punto de entrada CLI para iniciar The Other Side."""

from __future__ import annotations

import argparse
import threading
import time
import webbrowser

import uvicorn

from the_other_side.config import DEFAULT_HOST, DEFAULT_PORT


def _open_browser_later(url: str) -> None:
    time.sleep(1.0)
    try:
        webbrowser.open(url)
    except Exception:
        pass


def main() -> None:
    parser = argparse.ArgumentParser(
        prog="the-other-side",
        description="The Other Side — Panel de diagnóstico de red en campo (LLDP/CDP, MAC/OUI, Cable TDR, MTR y SNMP L2).",
    )
    parser.add_argument("--host", default=DEFAULT_HOST, help=f"Dirección de escucha (por defecto: {DEFAULT_HOST})")
    parser.add_argument("--port", type=int, default=DEFAULT_PORT, help=f"Puerto HTTP (por defecto: {DEFAULT_PORT})")
    parser.add_argument("--no-browser", action="store_true", help="No abrir automáticamente el navegador")
    args = parser.parse_args()

    url = f"http://{args.host}:{args.port}"
    if not args.no_browser:
        threading.Thread(target=_open_browser_later, args=(url,), daemon=True).start()

    uvicorn.run("the_other_side.api.app:app", host=args.host, port=args.port, log_level="info")


if __name__ == "__main__":
    main()
