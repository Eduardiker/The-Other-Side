"""Script multiplataforma para compilar TheOtherSide (.exe en Windows / binario en Linux) con PyInstaller."""

from __future__ import annotations

import os
import platform
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
ENTRY = ROOT / "packaging" / "entry_cli.py"
OUI_JSON = ROOT / "src" / "the_other_side" / "data" / "oui_builtin.json"


def main() -> None:
    sep = ";" if os.name == "nt" else ":"
    system = platform.system().lower()
    binary_name = "TheOtherSide"

    cmd = [
        sys.executable,
        "-m",
        "PyInstaller",
        "--noconfirm",
        "--clean",
        "--onefile",
        "--console",
        "--name",
        binary_name,
        "--paths",
        str(ROOT / "src"),
        "--add-data",
        f"{OUI_JSON}{sep}the_other_side/data",
        "--collect-submodules",
        "rich._unicode_data",
        "--hidden-import",
        "scapy.layers.l2",
        "--hidden-import",
        "scapy.layers.inet",
        "--exclude-module",
        "fastapi",
        "--exclude-module",
        "uvicorn",
        "--exclude-module",
        "websockets",
        "--exclude-module",
        "pytest",
        "--exclude-module",
        "tkinter",
        str(ENTRY),
    ]

    if system == "windows":
        cmd.insert(-1, "--hidden-import")
        cmd.insert(-1, "scapy.arch.windows")

    print("Ejecutando PyInstaller:", " ".join(cmd))
    subprocess.run(cmd, cwd=ROOT, check=True)


if __name__ == "__main__":
    main()
