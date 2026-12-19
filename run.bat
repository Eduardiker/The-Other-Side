@echo off
setlocal
cd /d "%~dp0"

if not exist ".venv\Scripts\python.exe" (
    echo [The Other Side] Creando entorno virtual Python...
    python -m venv .venv
    .venv\Scripts\python.exe -m pip install --upgrade pip
    .venv\Scripts\pip.exe install -e .
)

echo [The Other Side] Iniciando panel de diagnostico en http://127.0.0.1:8765
echo   Consejo: Para captura pasiva LLDP/CDP en Windows, instala Npcap y ejecuta como Administrador.
.venv\Scripts\python.exe -m the_other_side %*
