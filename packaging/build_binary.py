"""Script multiplataforma para compilar un ejecutable ligero (.exe Windows / binario Linux) con PyInstaller."""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
ENTRY = ROOT / "packaging" / "entry_cli.py"
OUI_JSON = ROOT / "src" / "the_other_side" / "data" / "oui_builtin.json"

EXCLUDES = [
    "scapy",
    "httpx",
    "httpcore",
    "anyio",
    "h11",
    "fastapi",
    "starlette",
    "uvicorn",
    "websockets",
    "pytest",
    "setuptools",
    "pkg_resources",
    "distutils",
    "tkinter",
    "unittest",
    "pydoc",
    "doctest",
    "markdown_it",
    "pygments",
]


def main() -> None:
    sep = ";" if os.name == "nt" else ":"
    cmd = [
        sys.executable,
        "-m",
        "PyInstaller",
        "--noconfirm",
        "--clean",
        "--onefile",
        "--console",
        "--name",
        "TheOtherSide",
        "--paths",
        str(ROOT / "src"),
        "--add-data",
        f"{OUI_JSON}{sep}the_other_side/data",
        "--collect-submodules",
        "rich._unicode_data",
    ]
    for mod in EXCLUDES:
        cmd.extend(["--exclude-module", mod])
    cmd.append(str(ENTRY))

    print("Ejecutando PyInstaller (perfil ligero):", " ".join(cmd))
    subprocess.run(cmd, cwd=ROOT, check=True)


if __name__ == "__main__":
    main()
