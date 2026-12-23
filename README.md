# The Other Side

Herramienta multiplataforma (**Windows CMD / PowerShell y Linux**) de diagnóstico de red en campo **100% desde terminal** para técnicos de infraestructuras (más app nativa Android en `android/`).

Al iniciarla te muestra un **menú compacto a 2 columnas** con tu interfaz activa y gateway, **ayuda contextual tipo Cisco (`?` o `<opción>?`, ej. `3?`, `s?`, `d?`)**, y **exportación directa a Markdown (`.md`) o texto plano (`.txt`)**:

1. **Auto-Test 1-Clic** — Capa 1 (enlace/cable), IP y servidor DHCP, Gateway (RTT + MAC/fabricante), tiempos DNS y salida WAN/IP pública.
2. **Enlace y Cable TDR** — Velocidad, dúplex, errores RX/TX, mapa visual de los 4 pares RJ-45 (T568B) y test **TDR por hardware** (`ethtool --cable-test` en Linux) con distancia al corte en metros.
3. **LLDP / CDP (Switch)** — Escucha pasiva en capa 2 (switch, puerto, VLAN nativa/voz, PoE, plataforma e IP de gestión), con captura nativa sin Scapy.
4. **Consulta MAC / OUI** — Individual o por lotes (pegando salidas de switch), con caché SQLite local, API online, detección LAA/L2 y descarga offline de la tabla IEEE.
5. **Red local (ARP)** — Tabla ARP pasiva o escaneo activo `/24` con fabricante y detección de Gateway.
6. **Ping y Multi-Ping** — Ping continuo con sparkline en vivo o **Multi-Ping simultáneo** contra hasta 8 objetivos (GW + DNS + Switch + `1.1.1.1`) para aislar cortes locales vs ISP.
7. **Traceroute / MTR** — Saltos L3, tiempos, pérdida, jitter y MAC/fabricante del primer salto local.
8. **Saltos L2 (SNMPv2c)** — Cliente ASN.1/BER propio que sigue una MAC/IP entre switches (`Q-BRIDGE`/`BRIDGE` + `LLDP`/`CDP`) hasta el puerto exacto.
9. **Puertos Switch (SNMPv2c)** — Lista todos los puertos (`ifAlias`, estado, velocidad, errores RX/TX y vecinos) con filtros *Solo UP* y *Solo errores*.
10. **Escáner Puertos TCP** — Perfiles de infraestructura/comunes/personalizado con captura de banners SSH/HTTP y certificados TLS.
11. **DNS y Calculadora Subredes (CIDR)** — Comparador de latencia DNS multi-servidor + calculadora de red, broadcast, máscara, **wildcard (ACL/OSPF)** y división en subredes.
12. **HTTP / SSL y Wake-on-LAN** — Tiempos DNS/TCP/TLS/TTFB, inspección de certificados SSL (**días hasta caducidad**, emisor, SANs) y envío de *Magic Packets* Wake-on-LAN.
13. **Monitor Cable / Flaps** — Vigila la interfaz cada 0,5 s registrando caídas UP/DOWN, bajadas de velocidad e incrementos de errores RX/TX mientras pruebas un latiguillo o roseta.
14. **Wi-Fi y Path-MTU** — Analizador Wi-Fi nativo (`netsh`/`nmcli`) con SSIDs, BSSID/fabricante, señal dBm/%, alertas de seguridad (Open/WEP/TKIP) y recomendación de canal 2.4 GHz (1/6/11) + descubrimiento **Path-MTU** por búsqueda binaria ICMP DF (detecta PPPoE 1492, VPN IPSec/WireGuard o Jumbo 9000 y calcula el TCP MSS óptimo).
15. **Mapa de Topología** — Sintetiza automáticamente NIC local, switch LLDP/CDP, saltos SNMP L2, Gateway, Traceroute, ARP, Wi-Fi y alertas Ciber en un **mapa ASCII** para terminal/TXT y un diagrama **Mermaid (`flowchart LR`)** embebido en los informes `.md`.
16. **Perfilar IPs (Masivo 360°)** — Acepta subred `/24`, rango (`192.168.1.1-50`), IPs pegadas o archivo `.txt/.csv` y extrae en paralelo RTT/TTL, MAC+fabricante, DNS PTR, **NetBIOS (UDP/137)**, **SNMP `sysName`/`sysDescr`**, 22 puertos con banners/HTTP/TLS, clasificación automática del equipo, riesgo, comandos de bastionado y **exportación directa a Excel (`.csv` UTF-8)**, `.md` o `.txt`.
- **`[S]` Ciber / Auditoría defensiva** — Submenú de auditoría para redes propias/autorizadas: detección de servicios inseguros o expuestos (Telnet, FTP, SMB, RDP, VNC, Docker 2375, Redis/MongoDB/SQL, HTTP plano, LDAP, SSHv1), auditoría paralela de red local `/24` y comprobación de comunidades **SNMP por defecto (`public` / `private`)** con severidad (`CRITICO/ALTO/MEDIO/BAJO`) y recomendaciones de bastionado.
- **`[D]` Complementos y Descargas** — Descarga bajo demanda la base IEEE OUI (+37.000 MACs), el catálogo de puertos TCP IANA, el instalador oficial de Npcap en Windows y actualizaciones desde GitHub Releases.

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

## App nativa para Android (`.apk` en Kotlin + Jetpack Compose)

En la carpeta `android/` se incluye la aplicación nativa para **Android 8.0+ (API 26+)** (sin Termux ni root), descargable directamente como **`TheOtherSide-android.apk`** en cada Release de GitHub:

- **`LAN 360°`**: enlace Ethernet USB-C/Wi-Fi + **Perfilador Masivo de IPs** (`/24`, rangos `.1-50` o IPs pegadas) con NetBIOS UDP/137 (saca nombre/dominio/MAC incluso en Android 10+), SNMP, 15 puertos, clasificación de equipo y badge de riesgo.
- **`Ciber`**: auditoría defensiva de 1 equipo o LAN `/24` (puertos inseguros, SSHv1, SNMP `public`/`private`) con recomendaciones y comandos RouterOS copiables.
- **`MAC`**: consulta individual o por lotes de fabricantes OUI (base offline + API online).
- **`Ping/MTU`**: monitor en vivo con gráfica Canvas, Traceroute/MTR y **Descubrimiento Path-MTU** (VPN/PPPoE).
- **`Herram.`**: trazador **SNMP L2** entre switches, **Calculadora CIDR/Wildcard**, **Inspector HTTP/SSL** (días hasta caducidad) y **Wake-on-LAN**, con exportación compartible a **Markdown+Mermaid** y **CSV para Excel**.

- **Compilar en local**:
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
