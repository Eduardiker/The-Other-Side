"""Utilidades HTTP ligeras basadas en la librería estándar (urllib) para mantener el .exe ultraligero."""

from __future__ import annotations

import asyncio
import json
import urllib.request
from collections.abc import Callable
from pathlib import Path
from typing import Any

USER_AGENT = "The-Other-Side-NetDiag/0.2"


def _sync_get_bytes(url: str, timeout: float = 5.0, headers: dict[str, str] | None = None) -> tuple[int, bytes]:
    req_headers = {"User-Agent": USER_AGENT}
    if headers:
        req_headers.update(headers)
    req = urllib.request.Request(url, headers=req_headers)
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return int(resp.status), resp.read()


async def http_get_text(url: str, timeout: float = 5.0, headers: dict[str, str] | None = None) -> tuple[int, str]:
    status, data = await asyncio.to_thread(_sync_get_bytes, url, timeout, headers)
    return status, data.decode("utf-8", errors="replace")


async def http_get_json(url: str, timeout: float = 5.0, headers: dict[str, str] | None = None) -> tuple[int, Any]:
    status, text = await http_get_text(url, timeout=timeout, headers=headers)
    return status, json.loads(text)


def _sync_download(
    url: str,
    dest_path: Path,
    timeout: float = 30.0,
    on_progress: Callable[[int, int | None], None] | None = None,
) -> Path:
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    dest_path.parent.mkdir(parents=True, exist_ok=True)
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        total_hdr = resp.headers.get("Content-Length")
        total = int(total_hdr) if total_hdr and total_hdr.isdigit() else None
        downloaded = 0
        with open(dest_path, "wb") as fh:
            while True:
                chunk = resp.read(65536)
                if not chunk:
                    break
                fh.write(chunk)
                downloaded += len(chunk)
                if on_progress:
                    on_progress(downloaded, total)
    return dest_path


async def http_download_file(
    url: str,
    dest_path: Path,
    timeout: float = 45.0,
    on_progress: Callable[[int, int | None], None] | None = None,
) -> Path:
    return await asyncio.to_thread(_sync_download, url, dest_path, timeout, on_progress)
