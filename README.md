# The Other Side

Herramienta multiplataforma (**Windows y Linux**) de diagnóstico de red en campo para técnicos de infraestructuras, con panel web local en tiempo real.

Permite responder en segundos a las preguntas habituales cuando te conectas a una roseta o patch panel:
- **Auto-Test 1-Clic del Punto de Red (estilo LinkRunner)** — Comprueba de golpe Capa 1 (enlace/cable), IP/servidor DHCP, Gateway (RTT + MAC/fabricante), tiempos DNS y salida WAN/IP pública en una tarjeta de estado `OK / AVISO / FALLO`.
- **¿Qué hay al otro lado del cable?** — Escucha pasiva de tramas **LLDP** (IEEE 802.1AB) y **CDP** (Cisco) para identificar switch, puerto, VLAN nativa/voz, PoE, modelo e IP de gestión.
- **¿De qué fabricante es esta MAC?** — Consulta híbrida de **MAC / OUI** con base integrada, caché SQLite persistente, consulta online automática (`maclookup.app` / `macvendors.com`), detección de MACs aleatorias (LAA) / protocolos L2 (STP, LLDP, VRRP, HSRP) y botón de descarga de la base completa oficial del IEEE para trabajar **100% offline** en salas técnicas sin internet.
- **¿Hay algún cable cortado o degradado?** — Diagnóstico físico del enlace (estado, velocidad, dúplex, errores RX/TX/CRC), mapa visual de los 4 pares RJ-45 (T568B), detección heurística (ej. caída a 100 Mbps en NIC Gigabit por fallo en pares 4-5 / 7-8) y prueba **TDR por hardware** (`ethtool --cable-test` en Linux) con estimación de distancia al corte en metros.
- **¿Cuántos saltos y qué tiempos tengo?** — Monitor continuo de **latencia, jitter y pérdida de paquetes** en vivo sobre WebSocket con gráfica en tiempo real, más **Traceroute / MTR** con MAC y fabricante del primer salto local.
- **¿Por qué switches pasa y cómo están sus puertos?** — Trazador automático de **saltos L2 entre switches por SNMPv2c** (cliente ASN.1/BER propio en Python) consultando `Q-BRIDGE-MIB`/`BRIDGE-MIB` y `LLDP-MIB`/`CISCO-CDP-MIB`, más un **Inspector completo de puertos de switch** (`ifAlias`, estado Admin/Oper, velocidad, errores físicos RX/TX y vecinos LLDP/CDP).
- **Puertos TCP, Banners/TLS, DNS y Wake-on-LAN** — Escáner rápido de puertos de infraestructura con captura de banners SSH/HTTP y certificados TLS, comparador de latencia DNS multi-servidor y envío de *Magic Packets* Wake-on-LAN por MAC.
- **Informes listos para ticket** — Exportación en un clic del diagnóstico completo en formato **Markdown (`.md`)**.

---

## Instalación y arranque rápido

### Requisitos
- **Python 3.10 o superior**
- En **Linux** (recomendado para TDR físico y LLDP/CDP):
  ```bash
  sudo apt install ethtool
  ```
- En **Windows** (recomendado para captura pasiva LLDP/CDP y ARP L2):
  - Instalar [Npcap](https://npcap.com/) (con la opción *WinPcap API-compatible Mode* marcada).

### Ejecutar en Linux / macOS
```bash
chmod +x run.sh
./run.sh
```
> Para capturar tramas pasivas LLDP/CDP y ejecutar pruebas TDR de cable cortado con `ethtool`, ejecuta con privilegios:
> ```bash
> sudo ./run.sh
> ```

### Ejecutar en Windows
Haz doble clic o abre una consola (como **Administrador** si quieres captura LLDP/CDP) y ejecuta:
```bat
run.bat
```

### Arranque manual con Python
```bash
python3 -m venv .venv
source .venv/bin/activate   # En Windows: .venv\Scripts\activate
pip install -e .
python -m the_other_side --host 127.0.0.1 --port 8765
```

El panel se abrirá automáticamente en `http://127.0.0.1:8765`.

---

## Notas técnicas en campo

1. **Test de cable cortado (TDR):**
   - En **Linux**, si la tarjeta de red física (Intel `igb`/`e1000e`/`igc`, Realtek `r8169`, Marvell, etc.) y el kernel soportan PHY cable testing, `ethtool --cable-test` muestra por cada par (`1-2`, `3-6`, `4-5`, `7-8`) si está `OK`, `Open Circuit` (cortado) o en cortocircuito junto con la distancia aproximada al fallo en metros.
   - En **Windows** o en adaptadores que no exponen TDR al SO, la herramienta analiza velocidad negociada, dúplex, contadores de error de trama y proporciona un diagnóstico heurístico inmediato.
2. **Escucha LLDP / CDP:**
   - Los switches envían anuncios LLDP cada ~30 segundos y CDP cada ~60 segundos. Si no aparece nada en 20s, selecciona la ventana de 35s o 62s.
3. **Traza de saltos L2 por SNMP:**
   - Desde la pestaña **LLDP/CDP**, cuando detectes el switch conectado a tu cable, pulsa **«Trazar L2 desde [IP] →»** para enviarlo directamente al trazador SNMP.
   - Desde la tabla **ARP**, puedes pulsar **«Trazar L2»** en cualquier host descubierto para localizar en qué switch y puerto exacto está conectado.

---

## App nativa para Android (.apk en Kotlin)

En la carpeta `android/` se incluye una aplicación nativa para **Android 8.0+ (API 26+)** construida con **Kotlin + Jetpack Compose** (sin depender de Termux ni root):

- **Enlace activo y escáner LAN `/24`**: detecta adaptadores **USB-C a Ethernet RJ-45** y Wi-Fi (`ConnectivityManager`), IP/subred, gateway, DNS, señal/velocidad y escanea equipos activos y puertos de infraestructura (`22`, `80`, `443`, `445`, `3389`, `8080`).
- **Consulta MAC / OUI**: misma base integrada + caché local + consulta online automática (`maclookup.app` / `macvendors.com`), extracción por lotes pegando tablas de switch y detección de MACs aleatorias (LAA) y protocolos L2.
- **Ping continuo con gráfica en vivo y Traceroute / MTR**: mide RTT, media, jitter y pérdida usando `/system/bin/ping` sin root.
- **Traza de saltos L2 entre switches (SNMPv2c)**: cliente ASN.1/BER puro en Kotlin que sigue tablas MAC (`Q-BRIDGE-MIB` / `BRIDGE-MIB`) y vecinos `LLDP`/`CDP` hasta el puerto exacto donde está pinchado el cable.
- **Compartir informe**: genera un informe Markdown y lo envía por el menú compartir nativo de Android (WhatsApp, correo, tickets, etc.).

### Compilar o descargar el APK
- **Desde GitHub Actions**: cada push en `android/` ejecuta los tests unitarios y publica el artefacto `TheOtherSide-android-debug-apk` listo para instalar en el móvil.
- **En local (Android Studio o CLI)**:
  ```bash
  cd android
  gradle testDebugUnitTest assembleDebug
  # APK generado en: android/app/build/outputs/apk/debug/app-debug.apk
  ```

---

## Ejecutar pruebas automatizadas

```bash
# Backend Python
.venv/bin/pytest -v

# App Android (Kotlin)
cd android && gradle testDebugUnitTest
```
