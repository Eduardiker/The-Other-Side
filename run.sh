#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR"

if [ ! -d ".venv" ]; then
  echo "[The Other Side] Creando entorno virtual Python..."
  python3 -m venv .venv
  .venv/bin/pip install --upgrade pip
  .venv/bin/pip install -e .
fi

echo "[The Other Side] Iniciando panel de diagnóstico en http://127.0.0.1:8765"
echo "  Consejo: Para captura LLDP/CDP y test TDR con ethtool en Linux, ejecuta con: sudo ./run.sh"
exec .venv/bin/python -m the_other_side "$@"
