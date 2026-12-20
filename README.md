# The Other Side

Herramienta multiplataforma (**Windows CMD / PowerShell y Linux**) de diagnóstico de red en campo **100% desde terminal** para técnicos de infraestructuras (más app nativa Android en `android/`).

Al iniciarla te da la bienvenida, detecta automáticamente tu interfaz de red y gateway, y te ofrece un **menú interactivo numerado** para lanzar cualquier diagnóstico y **exportar tanto resultados individuales como la sesión completa a Markdown (`.md`) o texto plano (`.txt`)**:

1. **Auto-Test 1-Clic del Punto de Red (estilo Fluke LinkRunner)** — Capa 1 (enlace/cable), IP y servidor DHCP, Gateway (RTT + MAC/fabricante), tiempos DNS y salida externa / IP pública WAN.
2. **Enlace físico y Test de Cable (TDR)** — Estado, velocidad, dúplex, errores RX/TX, mapa visual en consola de los 4 pares RJ-45 (T568B) y prueba **TDR por hardware** (`ethtool --cable-test` en Linux) con distancia aproximada al corte en metros.
3. **¿Qué hay al otro lado del cable? (LLDP / CDP)** — Escucha pasiva en capa 2 para identificar switch, puerto, VLAN nativa/voz, PoE, plataforma e IP de gestión.
4. **Consulta de MAC / Fabricante (OUI)** — Individual o por lotes (pegando salidas de switch), con base integrada, caché SQLite local, API online (`maclookup.app` / `macvendors.com`), detección de MACs aleatorias (LAA) / protocolos L2 y descarga de la tabla oficial completa del IEEE para trabajar **100% offline**.
5. **Descubrir equipos en red local (ARP)** — Tabla ARP pasiva o escaneo activo de la subred local con fabricante y detección del gateway.
6. **Monitor de Ping continuo en vivo** — RTT, mín/media/máx, jitter, pérdida y gráfica *sparkline* en tiempo real dentro de la propia terminal.
7. **Traceroute / MTR (Saltos L3)** — Tabla salto a salto con pérdida, tiempos, jitter y MAC/fabricante del primer salto local.
8. **Saltos L2 entre Switches (SNMPv2c)** — Cliente ASN.1/BER propio en Python que sigue una MAC o IP por `Q-BRIDGE-MIB`/`BRIDGE-MIB` y `LLDP-MIB`/`CISCO-CDP-MIB` mostrando el árbol de switches hasta el puerto exacto donde está pinchado el cable.
9. **Inspector de Puertos de un Switch (SNMPv2c)** — Lista todos los puertos de un switch (`ifAlias`, estado, velocidad, errores físicos RX/TX y vecinos LLDP/CDP) con filtro rápido de puertos `UP` o con errores.
10. **Puertos TCP (Banners/TLS), Comparador DNS y Wake-on-LAN** — Escáner TCP con banners SSH/HTTP y certificados TLS, comparador de latencia DNS multi-servidor y envío de *Magic Packets* Wake-on-LAN.
11. **Centro de Descargas y Complementos (`[D]`)** — Mantiene el `.exe` ligero y permite descargar bajo demanda la **base completa IEEE OUI** (+37.000 fabricantes offline), el **catálogo IANA de puertos TCP**, el **instalador oficial de Npcap en Windows** (también ofrecido automáticamente en la opción 3) y comprobar/descargar **actualizaciones desde GitHub Releases**.

---

## Instalación y arranque rápido (Terminal)

### Requisitos
- **Python 3.10 o superior**
- En **Linux** (recomendado para TDR físico y LLDP/CDP):
  ```bash
  sudo apt install ethtool
  ```
- En **Windows** (recomendado para captura pasiva LLDP/CDP y ARP L2):
  - Instalar [Npcap](https://npcap.com/) (con la opción *WinPcap API-compatible Mode*).

### Ejecutar en Windows (CMD / PowerShell)
Abre CMD o PowerShell (como **Administrador** si necesitas captura LLDP/CDP) y ejecuta:
```bat
run.bat
```

### Ejecutar en Linux / macOS
```bash
chmod +x run.sh
./run.sh
```
> Para escucha pasiva LLDP/CDP y pruebas TDR de cable cortado con `ethtool`, ejecuta con `sudo ./run.sh`.

### Arranque manual con Python
```bash
python3 -m venv .venv
source .venv/bin/activate   # En Windows: .venv\Scripts\activate
pip install -e .
python -m the_other_side
```

> **Modo web opcional:** si en algún momento prefieres usar el panel web local clásico, instala los extras (`pip install -e ".[web]"`) y ejecuta `python -m the_other_side --web`.

---

## Exportación de informes (`.md` y `.txt`)

- Al finalizar **cualquier prueba**, la aplicación te preguntará directamente:
  `¿Exportar este resultado? [m] Markdown (.md) / [t] Texto (.txt) / [Enter] Continuar`
- También puedes pulsar **`E`** en el menú principal en cualquier momento para guardar **todos los resultados acumulados de la sesión** en un único archivo `.md` o `.txt` listo para adjuntar a un ticket.

---

## App nativa para Android (.apk en Kotlin)

En la carpeta `android/` se incluye una aplicación nativa para **Android 8.0+ (API 26+)** construida con **Kotlin + Jetpack Compose** (sin Termux ni root), con enlace USB-C Ethernet/Wi-Fi, escáner LAN `/24`, consulta MAC/OUI, Ping/MTR en vivo y traza SNMPv2c L2 entre switches.

- **Desde GitHub Actions**: cada push en `android/` ejecuta los tests unitarios y publica el artefacto `TheOtherSide-android-debug-apk`.
- **En local**:
  ```bash
  cd android && gradle testDebugUnitTest assembleDebug
  ```

---

## Ejecutar pruebas automatizadas

```bash
# Backend Python + CLI interactiva + Exportadores .md/.txt
.venv/bin/pytest -v

# App Android (Kotlin)
cd android && gradle testDebugUnitTest
```
