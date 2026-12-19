/**
 * Controlador principal de The Other Side.
 */

import { api } from "./api.js";
import {
  PingLatencyChart,
  renderCableWiremap,
  renderL3HopDiagram,
  renderSnmpTopology,
} from "./charts.js";
import {
  copyToClipboard,
  downloadTextFile,
  escapeHtml,
  extractMacCandidates,
  formatDuplex,
  formatMs,
  formatSpeed,
  showToast,
} from "./utils.js";

const state = {
  overview: null,
  selectedInterface: null,
  cableResult: null,
  autotest: null,
  neighbors: [],
  arpEntries: [],
  traceroute: null,
  snmpTrace: null,
  snmpPorts: null,
  portScan: null,
  pingWs: null,
  pingChart: null,
};

// ---------------------------------------------------------------------------
// Inicialización y Navegación
// ---------------------------------------------------------------------------

document.addEventListener("DOMContentLoaded", () => {
  initTheme();
  initTabs();
  initEventHandlers();

  const pingCanvas = document.getElementById("ping-chart");
  if (pingCanvas) {
    state.pingChart = new PingLatencyChart(pingCanvas);
    window.addEventListener("resize", () => state.pingChart && state.pingChart.draw());
  }

  loadOverview();
});

function initTheme() {
  const saved = localStorage.getItem("tos-theme") || "light";
  applyTheme(saved);
  document.getElementById("btn-theme-toggle")?.addEventListener("click", () => {
    const current = document.documentElement.getAttribute("data-theme") || "light";
    const next = current === "dark" ? "light" : "dark";
    applyTheme(next);
    localStorage.setItem("tos-theme", next);
    state.pingChart?.draw();
  });
}

function applyTheme(theme) {
  document.documentElement.setAttribute("data-theme", theme);
  document.getElementById("theme-icon-sun")?.classList.toggle("hidden", theme === "dark");
  document.getElementById("theme-icon-moon")?.classList.toggle("hidden", theme !== "dark");
}

function switchTab(tabId) {
  document.querySelectorAll(".nav-item").forEach((btn) => {
    btn.classList.toggle("active", btn.dataset.tab === tabId);
  });
  document.querySelectorAll(".tab-panel").forEach((panel) => {
    panel.classList.toggle("active", panel.id === `tab-${tabId}`);
  });
  if (tabId === "latency") {
    state.pingChart?.draw();
  }
}

function initTabs() {
  document.querySelectorAll(".nav-item").forEach((btn) => {
    btn.addEventListener("click", () => switchTab(btn.dataset.tab));
  });
}

function initEventHandlers() {
  document.getElementById("global-nic-select")?.addEventListener("change", (e) => {
    state.selectedInterface = e.target.value;
    renderSelectedNicMetrics();
    renderInterfacesTable();
  });

  document.getElementById("btn-refresh-overview")?.addEventListener("click", () => {
    loadOverview(true);
  });

  document.getElementById("btn-export-report")?.addEventListener("click", handleExportReport);
  document.getElementById("btn-run-autotest")?.addEventListener("click", handleRunAutoTest);
  document.getElementById("btn-run-cable-test")?.addEventListener("click", handleRunCableTest);
  document.getElementById("btn-listen-lldp")?.addEventListener("click", handleListenLldp);
  document.getElementById("mac-lookup-form")?.addEventListener("submit", handleMacLookup);
  document.getElementById("btn-sync-ieee")?.addEventListener("click", handleSyncIeee);
  document.getElementById("btn-arp-passive")?.addEventListener("click", () => handleArpScan(false));
  document.getElementById("btn-arp-active")?.addEventListener("click", () => handleArpScan(true));
  document.getElementById("arp-filter-input")?.addEventListener("input", renderArpTable);
  document.getElementById("btn-ping-toggle")?.addEventListener("click", togglePingMonitor);
  document.getElementById("btn-run-mtr")?.addEventListener("click", handleRunMtr);
  document.getElementById("snmp-trace-form")?.addEventListener("submit", handleSnmpTrace);
  document.getElementById("btn-snmp-ports")?.addEventListener("click", handleSnmpPorts);
  document.getElementById("snmp-ports-only-up")?.addEventListener("change", renderSnmpPortsTable);
  document.getElementById("snmp-ports-only-errors")?.addEventListener("change", renderSnmpPortsTable);
  document.getElementById("port-scan-form")?.addEventListener("submit", handlePortScan);
  document.getElementById("ports-profile")?.addEventListener("change", (e) => {
    const customInput = document.getElementById("ports-custom");
    if (customInput) customInput.disabled = e.target.value !== "custom";
  });
  document.getElementById("dns-check-form")?.addEventListener("submit", handleDnsCheck);
  document.getElementById("wol-form")?.addEventListener("submit", handleSendWol);

  document.getElementById("ping-quick-targets")?.addEventListener("click", (e) => {
    const btn = e.target.closest(".chip-btn");
    if (!btn) return;
    const target = btn.dataset.target;
    if (!target) return;
    document.getElementById("ping-target-input").value = target;
    if (state.pingWs) {
      stopPingMonitor();
      startPingMonitor();
    }
  });
}

// ---------------------------------------------------------------------------
// Overview e Interfaces
// ---------------------------------------------------------------------------

async function loadOverview(notify = false) {
  try {
    const data = await api.getOverview();
    state.overview = data;

    document.getElementById("sys-meta").textContent =
      `${data.hostname} · ${data.os_name} · v${data.app_version}`;

    const adminBadge = document.getElementById("admin-badge");
    if (data.is_admin) {
      adminBadge.textContent = "Privilegios Admin/Root";
      adminBadge.className = "status-chip status-ok";
    } else {
      adminBadge.textContent = "Modo estándar";
      adminBadge.className = "status-chip status-warn";
      adminBadge.title = "Para captura LLDP/CDP o TDR por hardware en Linux ejecuta con sudo (o como Administrador en Windows).";
    }

    const totalOui = data.oui_builtin_count + data.oui_cache_count;
    document.getElementById("oui-count-indicator").textContent = `${totalOui.toLocaleString("es-ES")} prefijos`;
    document.getElementById("oui-builtin-stat").textContent = `${data.oui_builtin_count.toLocaleString("es-ES")}`;
    document.getElementById("oui-cached-stat").textContent = `${data.oui_cache_count.toLocaleString("es-ES")}`;

    const select = document.getElementById("global-nic-select");
    const prev = state.selectedInterface;
    select.innerHTML = data.interfaces
      .map((nic) => {
        const tag = nic.is_up ? `${nic.speed_mbps ? nic.speed_mbps + "M" : "UP"}` : "DOWN";
        return `<option value="${escapeHtml(nic.name)}">${escapeHtml(nic.name)} · ${tag}</option>`;
      })
      .join("");

    if (prev && data.interfaces.some((n) => n.name === prev)) {
      state.selectedInterface = prev;
    } else if (data.interfaces.length > 0) {
      state.selectedInterface = data.interfaces[0].name;
    }
    select.value = state.selectedInterface || "";

    renderSelectedNicMetrics();
    renderInterfacesTable();
    updateGatewayQuickChip();

    if (notify) showToast("Interfaces y contadores actualizados.");
  } catch (err) {
    showToast(`Error cargando sistema: ${err.message}`);
  }
}

function getSelectedNic() {
  if (!state.overview) return null;
  return state.overview.interfaces.find((n) => n.name === state.selectedInterface) || null;
}

function updateGatewayQuickChip() {
  const nic = getSelectedNic();
  const gw = nic?.gateway || state.overview?.interfaces.find((n) => n.gateway)?.gateway || null;
  document.getElementById("sidebar-gateway").textContent = gw || "No detectado";

  const container = document.getElementById("ping-quick-targets");
  if (!container) return;
  const existingGw = container.querySelector('[data-role="gw"]');
  if (existingGw) existingGw.remove();
  if (gw) {
    const btn = document.createElement("button");
    btn.type = "button";
    btn.className = "chip-btn";
    btn.dataset.target = gw;
    btn.dataset.role = "gw";
    btn.textContent = `GW ${gw}`;
    container.prepend(btn);
  }
}

function renderSelectedNicMetrics() {
  const nic = getSelectedNic();
  if (!nic) return;

  const linkEl = document.getElementById("nic-stat-link");
  linkEl.textContent = nic.is_up ? "Enlace UP" : "Link DOWN";
  linkEl.style.color = nic.is_up ? "var(--ok)" : "var(--fault)";

  document.getElementById("nic-stat-name").textContent = nic.name;
  document.getElementById("nic-stat-speed").textContent = formatSpeed(nic.speed_mbps);
  document.getElementById("nic-stat-mtu").textContent = `${formatDuplex(nic.duplex)} · MTU ${nic.mtu}`;
  document.getElementById("nic-stat-ip").textContent = nic.ipv4[0] || "Sin IPv4";
  document.getElementById("nic-stat-gw").textContent = nic.gateway ? `GW ${nic.gateway}` : "Sin gateway";
  document.getElementById("nic-stat-mac").textContent = nic.mac || "N/D";
  document.getElementById("nic-stat-vendor").textContent = nic.vendor || "Fabricante no resuelto";

  const errEl = document.getElementById("nic-stat-errors");
  errEl.textContent = `${nic.rx_errors} / ${nic.tx_errors}`;
  errEl.style.color = nic.rx_errors + nic.tx_errors > 0 ? "var(--fault)" : "var(--ok)";
  document.getElementById("nic-stat-drops").textContent = `Descartes: ${nic.rx_drops} / ${nic.tx_drops}`;

  if (!state.cableResult || state.cableResult.interface !== nic.name) {
    renderCableWiremap(document.getElementById("cable-wiremap-container"), [], nic.is_up);
  }
  updateGatewayQuickChip();
}

function healthChip(health) {
  switch (health) {
    case "ok":
      return '<span class="status-chip status-ok">Correcto</span>';
    case "warning":
      return '<span class="status-chip status-warn">Atención</span>';
    case "critical":
      return '<span class="status-chip status-fault">Crítico</span>';
    default:
      return '<span class="status-chip status-neutral">Caído</span>';
  }
}

function renderInterfacesTable() {
  const tbody = document.getElementById("interfaces-tbody");
  if (!tbody || !state.overview) return;

  tbody.innerHTML = state.overview.interfaces
    .map((nic) => {
      const selected = nic.name === state.selectedInterface ? "selected-row" : "";
      const stateBadge = nic.is_up
        ? '<span class="status-chip status-ok">UP</span>'
        : '<span class="status-chip status-neutral">DOWN</span>';
      return `
        <tr class="clickable-row ${selected}" data-nic="${escapeHtml(nic.name)}">
          <td><strong>${escapeHtml(nic.name)}</strong> ${nic.is_virtual_guess ? '<span class="muted">(virtual)</span>' : ""}</td>
          <td>${stateBadge}</td>
          <td class="mono">${escapeHtml(formatSpeed(nic.speed_mbps))}</td>
          <td>${escapeHtml(formatDuplex(nic.duplex))}</td>
          <td class="mono">${escapeHtml(nic.ipv4[0] || "—")}</td>
          <td class="mono">${escapeHtml(nic.mac || "—")}</td>
          <td class="mono">${nic.rx_errors} / ${nic.tx_errors}</td>
          <td>${healthChip(nic.health)}</td>
        </tr>
      `;
    })
    .join("");

  tbody.querySelectorAll("tr[data-nic]").forEach((row) => {
    row.addEventListener("click", () => {
      state.selectedInterface = row.dataset.nic;
      document.getElementById("global-nic-select").value = state.selectedInterface;
      renderSelectedNicMetrics();
      renderInterfacesTable();
    });
  });
}

// ---------------------------------------------------------------------------
// Test físico de Cable (TDR)
// ---------------------------------------------------------------------------

async function handleRunCableTest() {
  const iface = state.selectedInterface;
  if (!iface) {
    showToast("Selecciona una interfaz primero.");
    return;
  }
  const btn = document.getElementById("btn-run-cable-test");
  btn.disabled = true;
  btn.textContent = "Analizando enlace y cable...";

  try {
    const res = await api.runCableTest(iface, true);
    state.cableResult = res;

    renderCableWiremap(document.getElementById("cable-wiremap-container"), res.pairs, res.link_detected);

    const badge = document.getElementById("cable-overall-badge");
    const statusMap = {
      ok: ["Cable y enlace OK", "status-ok"],
      degraded: ["Enlace degradado", "status-warn"],
      fault: ["Fallo físico detectado", "status-fault"],
      disconnected: ["Sin enlace físico", "status-fault"],
      unknown: ["Sin determinar", "status-neutral"],
    };
    const [label, cls] = statusMap[res.overall_status] || statusMap.unknown;
    badge.textContent = label;
    badge.className = `status-chip ${cls}`;

    document.getElementById("cable-tdr-subtitle").textContent = res.tdr_supported
      ? `Resultado TDR hardware (${res.tdr_source}) sobre ${res.interface}.`
      : `Análisis heurístico sobre ${res.interface} (${res.os_name}).`;

    const notice = document.getElementById("cable-tdr-notice");
    if (res.tdr_message) {
      notice.textContent = res.tdr_message;
      notice.className = `callout mt-md ${res.tdr_supported ? "callout-ok" : "callout-warn"}`;
      notice.classList.remove("hidden");
    } else {
      notice.classList.add("hidden");
    }

    const findingsList = document.getElementById("cable-findings-list");
    const extraStats = Object.entries(res.driver_stats || {}).map(
      ([k, v]) => `Contador de driver \`${k}\`: ${v}`
    );
    const allFindings = [...(res.findings || []), ...extraStats];
    findingsList.innerHTML = allFindings
      .map((text) => {
        const low = text.toLowerCase();
        const itemCls = low.includes("fallo") || low.includes("crític") || low.includes("cortado")
          ? "is-fault"
          : low.includes("atención") || low.includes("100 mbps") || low.includes("half") || low.includes("errores")
            ? "is-warn"
            : "is-ok";
        return `<li class="finding-item ${itemCls}">${escapeHtml(text)}</li>`;
      })
      .join("");

    const rawDetails = document.getElementById("cable-raw-details");
    const rawPre = document.getElementById("cable-raw-output");
    if (res.raw_output) {
      rawPre.textContent = res.raw_output;
      rawDetails.classList.remove("hidden");
    } else {
      rawDetails.classList.add("hidden");
    }

    showToast(`Diagnóstico de cable completado para ${iface}.`);
  } catch (err) {
    showToast(`Error en test de cable: ${err.message}`);
  } finally {
    btn.disabled = false;
    btn.textContent = "Ejecutar Test de Cable (TDR)";
  }
}

// ---------------------------------------------------------------------------
// Escucha pasiva LLDP / CDP
// ---------------------------------------------------------------------------

async function handleListenLldp() {
  const iface = state.selectedInterface;
  if (!iface) {
    showToast("Selecciona una interfaz de red.");
    return;
  }
  const duration = Number(document.getElementById("lldp-duration").value || 20);
  const btn = document.getElementById("btn-listen-lldp");
  const progWrap = document.getElementById("lldp-progress-wrap");
  const progFill = document.getElementById("lldp-progress-fill");
  const countdown = document.getElementById("lldp-countdown");

  btn.disabled = true;
  progWrap.classList.remove("hidden");

  const startTs = Date.now();
  const timer = setInterval(() => {
    const elapsed = (Date.now() - startTs) / 1000;
    const pct = Math.min(100, (elapsed / duration) * 100);
    progFill.style.width = `${pct}%`;
    countdown.textContent = `${Math.max(0, Math.ceil(duration - elapsed))}s`;
  }, 200);

  try {
    const res = await api.listenNeighbors(iface, duration);
    state.neighbors = res.neighbors || [];

    const warnBox = document.getElementById("lldp-warnings");
    warnBox.innerHTML = (res.warnings || [])
      .map((w) => `<div class="callout callout-warn">${escapeHtml(w)}</div>`)
      .join("");

    const grid = document.getElementById("lldp-results");
    if (state.neighbors.length === 0) {
      grid.innerHTML = `
        <div class="empty-state">
          <p>No se capturó ningún vecino LLDP/CDP en <strong>${escapeHtml(iface)}</strong>.</p>
          <p class="muted">Comprueba que el cable tenga enlace activo y que el switch emita LLDP o CDP.</p>
        </div>
      `;
    } else {
      grid.innerHTML = state.neighbors
        .map((nb) => {
          const mgmtIp = nb.management_ips?.[0] || "";
          return `
            <div class="neighbor-card">
              <div class="neighbor-card-head">
                <h3 class="neighbor-title">${escapeHtml(nb.system_name || nb.source_mac)}</h3>
                <span class="status-chip status-ok">${escapeHtml(nb.protocol)}</span>
              </div>
              <div class="kv-grid">
                <div class="kv-item">
                  <span class="kv-key">Puerto del switch</span>
                  <span class="kv-val mono">${escapeHtml(nb.port_id || "—")}</span>
                </div>
                <div class="kv-item">
                  <span class="kv-key">VLAN nativa / Voz</span>
                  <span class="kv-val mono">${nb.vlan_id ?? "—"} ${nb.vlan_name ? `(${escapeHtml(nb.vlan_name)})` : ""} ${nb.voice_vlan_id ? `· Voz ${nb.voice_vlan_id}` : ""}</span>
                </div>
                <div class="kv-item">
                  <span class="kv-key">IP de gestión</span>
                  <span class="kv-val mono">${escapeHtml(nb.management_ips?.join(", ") || "—")}</span>
                </div>
                <div class="kv-item">
                  <span class="kv-key">MAC y fabricante</span>
                  <span class="kv-val mono">${escapeHtml(nb.source_mac)}</span>
                  <span class="muted">${escapeHtml(nb.source_vendor || "Desconocido")}</span>
                </div>
                ${nb.platform ? `<div class="kv-item"><span class="kv-key">Modelo / Plataforma</span><span class="kv-val">${escapeHtml(nb.platform)}</span></div>` : ""}
                ${nb.poe_info ? `<div class="kv-item"><span class="kv-key">Alimentación PoE</span><span class="kv-val">${escapeHtml(nb.poe_info)}</span></div>` : ""}
              </div>
              ${nb.system_description ? `<div class="muted" style="font-size:12px">${escapeHtml(nb.system_description)}</div>` : ""}
              <div class="inline-row">
                <span class="muted" style="font-size:11.5px">${escapeHtml((nb.capabilities || []).join(" · "))}</span>
                ${
                  mgmtIp
                    ? `<button type="button" class="btn btn-secondary btn-xs" data-send-snmp="${escapeHtml(mgmtIp)}">Trazar L2 desde ${escapeHtml(mgmtIp)} →</button>`
                    : ""
                }
              </div>
            </div>
          `;
        })
        .join("");

      grid.querySelectorAll("[data-send-snmp]").forEach((b) => {
        b.addEventListener("click", () => {
          document.getElementById("snmp-seed-ip").value = b.dataset.sendSnmp;
          switchTab("snmp");
          showToast(`Switch ${b.dataset.sendSnmp} cargado en el trazador SNMP.`);
        });
      });
    }
  } catch (err) {
    showToast(`Error en escucha LLDP/CDP: ${err.message}`);
  } finally {
    clearInterval(timer);
    btn.disabled = false;
    progWrap.classList.add("hidden");
    progFill.style.width = "0%";
  }
}

// ---------------------------------------------------------------------------
// MAC / OUI y ARP
// ---------------------------------------------------------------------------

async function handleMacLookup(e) {
  e.preventDefault();
  const raw = document.getElementById("mac-input").value;
  const allowOnline = document.getElementById("mac-online-toggle").checked;
  const candidates = extractMacCandidates(raw);

  if (candidates.length === 0) {
    showToast("Introduce al menos una dirección MAC o prefijo OUI.");
    return;
  }

  const btn = document.getElementById("btn-mac-lookup");
  btn.disabled = true;
  btn.textContent = "Consultando...";

  try {
    const results =
      candidates.length === 1
        ? [await api.lookupMac(candidates[0], allowOnline)]
        : await api.lookupMacBatch(candidates, allowOnline);

    const container = document.getElementById("mac-lookup-results");
    container.innerHTML = results
      .map((r) => {
        const badgeCls = !r.is_valid
          ? "status-fault"
          : r.source === "online" || r.source === "cache" || r.source === "builtin" || r.source === "special"
            ? "status-ok"
            : "status-warn";
        const sourceLabels = {
          special: "Protocolo L2",
          cache: "Caché local",
          builtin: "Base integrada",
          online: "Internet (API)",
          unknown: "No encontrado",
        };
        return `
          <div class="mac-result-card">
            <div class="mac-result-top">
              <div>
                <strong class="mono">${escapeHtml(r.mac || r.query)}</strong>
                <span class="muted mono" style="margin-left:8px;font-size:11.5px">${escapeHtml(r.oui_prefix)}</span>
              </div>
              <span class="status-chip ${badgeCls}">${escapeHtml(sourceLabels[r.source] || r.source)}</span>
            </div>
            <div style="font-weight:600;font-size:13.5px">${escapeHtml(r.vendor)}</div>
            ${r.device_hint ? `<div class="muted" style="font-size:12px">Tipo probable: ${escapeHtml(r.device_hint)}</div>` : ""}
            ${(r.notes || []).map((n) => `<div class="muted" style="font-size:11.5px">• ${escapeHtml(n)}</div>`).join("")}
          </div>
        `;
      })
      .join("");

    loadOverview(false);
  } catch (err) {
    showToast(`Error consultando MAC: ${err.message}`);
  } finally {
    btn.disabled = false;
    btn.textContent = "Identificar MAC";
  }
}

async function handleSyncIeee() {
  const btn = document.getElementById("btn-sync-ieee");
  const statusEl = document.getElementById("ieee-sync-status");
  btn.disabled = true;
  btn.textContent = "Descargando tabla IEEE...";
  statusEl.className = "callout mt-md";
  statusEl.textContent = "Descargando tabla oficial MA-L (oui.csv) desde standards-oui.ieee.org...";
  statusEl.classList.remove("hidden");

  try {
    const res = await api.syncIeeeOui();
    statusEl.className = "callout callout-ok mt-md";
    statusEl.textContent = `Base IEEE sincronizada: ${Number(res.imported).toLocaleString("es-ES")} fabricantes guardados en caché local offline.`;
    showToast("Base IEEE OUI descargada para uso sin conexión.");
    loadOverview(false);
  } catch (err) {
    statusEl.className = "callout callout-fault mt-md";
    statusEl.textContent = `Error al sincronizar IEEE OUI: ${err.message}`;
  } finally {
    btn.disabled = false;
    btn.textContent = "Descargar base IEEE offline";
  }
}

async function handleArpScan(active) {
  const btn = document.getElementById(active ? "btn-arp-active" : "btn-arp-passive");
  const orig = btn.textContent;
  btn.disabled = true;
  btn.textContent = active ? "Escaneando subred..." : "Leyendo ARP...";

  try {
    const res = await api.scanArp(state.selectedInterface, active, true);
    state.arpEntries = res.entries || [];
    document.getElementById("arp-meta-desc").textContent =
      `${state.arpEntries.length} equipos detectados (${res.subnet || "tabla global del SO"} · método: ${res.method}).`;
    document.getElementById("arp-warnings").innerHTML = (res.warnings || [])
      .map((w) => `<div class="callout callout-warn">${escapeHtml(w)}</div>`)
      .join("");
    renderArpTable();
    showToast(`${state.arpEntries.length} vecinos ARP cargados.`);
  } catch (err) {
    showToast(`Error en escaneo ARP: ${err.message}`);
  } finally {
    btn.disabled = false;
    btn.textContent = orig;
  }
}

function renderArpTable() {
  const tbody = document.getElementById("arp-tbody");
  const q = (document.getElementById("arp-filter-input")?.value || "").trim().toLowerCase();
  const filtered = state.arpEntries.filter(
    (e) =>
      !q ||
      e.ip.toLowerCase().includes(q) ||
      e.mac.toLowerCase().includes(q) ||
      e.vendor.toLowerCase().includes(q)
  );

  if (filtered.length === 0) {
    tbody.innerHTML = '<tr><td colspan="7" class="empty-cell">No hay vecinos ARP que coincidan con el filtro.</td></tr>';
    return;
  }

  tbody.innerHTML = filtered
    .map((e) => {
      const gwBadge = e.is_gateway ? ' <span class="status-chip status-ok">Gateway</span>' : "";
      const laaBadge = e.is_locally_administered ? ' <span class="status-chip status-warn">LAA</span>' : "";
      return `
        <tr>
          <td class="mono"><strong>${escapeHtml(e.ip)}</strong>${gwBadge}</td>
          <td class="mono">${escapeHtml(e.mac)}${laaBadge}</td>
          <td>${escapeHtml(e.vendor)}</td>
          <td class="muted">${escapeHtml(e.vendor_source)}</td>
          <td class="mono">${escapeHtml(e.interface || "—")}</td>
          <td class="mono muted">${escapeHtml(e.state || "—")}</td>
          <td>
            <div style="display:flex;gap:5px;flex-wrap:wrap">
              <button type="button" class="btn btn-ghost btn-xs" data-copy="${escapeHtml(e.mac)}">Copiar MAC</button>
              <button type="button" class="btn btn-ghost btn-xs" data-ping="${escapeHtml(e.ip)}">Ping</button>
              <button type="button" class="btn btn-ghost btn-xs" data-ports-ip="${escapeHtml(e.ip)}">Puertos</button>
              <button type="button" class="btn btn-ghost btn-xs" data-snmp-mac="${escapeHtml(e.mac)}">Trazar L2</button>
              <button type="button" class="btn btn-ghost btn-xs" data-wol-mac="${escapeHtml(e.mac)}">WoL</button>
            </div>
          </td>
        </tr>
      `;
    })
    .join("");

  tbody.querySelectorAll("[data-copy]").forEach((b) =>
    b.addEventListener("click", () => copyToClipboard(b.dataset.copy))
  );
  tbody.querySelectorAll("[data-ping]").forEach((b) =>
    b.addEventListener("click", () => {
      document.getElementById("ping-target-input").value = b.dataset.ping;
      document.getElementById("mtr-target-input").value = b.dataset.ping;
      switchTab("latency");
      stopPingMonitor();
      startPingMonitor();
    })
  );
  tbody.querySelectorAll("[data-ports-ip]").forEach((b) =>
    b.addEventListener("click", () => {
      document.getElementById("ports-target").value = b.dataset.portsIp;
      switchTab("tools");
      showToast(`IP ${b.dataset.portsIp} lista en el escáner de puertos.`);
    })
  );
  tbody.querySelectorAll("[data-snmp-mac]").forEach((b) =>
    b.addEventListener("click", () => {
      document.getElementById("snmp-target").value = b.dataset.snmpMac;
      switchTab("snmp");
      showToast(`MAC ${b.dataset.snmpMac} lista en el trazador SNMP L2.`);
    })
  );
  tbody.querySelectorAll("[data-wol-mac]").forEach((b) =>
    b.addEventListener("click", () => {
      document.getElementById("wol-mac").value = b.dataset.wolMac;
      switchTab("tools");
      showToast(`MAC ${b.dataset.wolMac} cargada en Wake-on-LAN.`);
    })
  );
}

// ---------------------------------------------------------------------------
// Latencia en vivo (WebSocket) y Traceroute / MTR
// ---------------------------------------------------------------------------

function togglePingMonitor() {
  if (state.pingWs) {
    stopPingMonitor();
  } else {
    startPingMonitor();
  }
}

function startPingMonitor() {
  const target = (document.getElementById("ping-target-input").value || "").trim();
  const interval = document.getElementById("ping-interval-select").value || "1.0";
  if (!target) {
    showToast("Introduce una IP o dominio para monitorizar.");
    return;
  }

  state.pingChart?.reset();
  const btn = document.getElementById("btn-ping-toggle");
  btn.textContent = "Detener monitor";
  btn.classList.remove("btn-primary");
  btn.classList.add("btn-danger");

  const ws = new WebSocket(api.buildPingWsUrl(target, interval));
  state.pingWs = ws;

  ws.onmessage = (evt) => {
    const sample = JSON.parse(evt.data);
    if (sample.error && !sample.seq) {
      showToast(`Monitor ping: ${sample.error}`);
      stopPingMonitor();
      return;
    }

    document.getElementById("ping-resolved-label").textContent =
      `Monitorizando ${sample.target}${sample.resolved_ip ? ` (${sample.resolved_ip})` : ""} · ${sample.sent} sondas enviadas`;

    document.getElementById("ping-last").textContent = sample.success ? formatMs(sample.rtt_ms) : "Pérdida";
    document.getElementById("ping-last").style.color = sample.success ? "var(--ok)" : "var(--fault)";
    document.getElementById("ping-avg").textContent = formatMs(sample.avg_ms);
    document.getElementById("ping-minmax").textContent =
      sample.min_ms != null ? `${sample.min_ms} / ${sample.max_ms} ms` : "—";
    document.getElementById("ping-jitter").textContent = formatMs(sample.jitter_ms);

    const lossEl = document.getElementById("ping-loss");
    lossEl.textContent = `${sample.loss_pct}%`;
    lossEl.style.color = sample.loss_pct > 5 ? "var(--fault)" : sample.loss_pct > 0 ? "var(--warn)" : "var(--ok)";

    state.pingChart?.push(sample);
  };

  ws.onerror = () => {
    showToast("Error en la conexión WebSocket de ping.");
    stopPingMonitor();
  };

  ws.onclose = () => {
    if (state.pingWs === ws) {
      stopPingMonitor();
    }
  };
}

function stopPingMonitor() {
  if (state.pingWs) {
    const ws = state.pingWs;
    state.pingWs = null;
    if (ws.readyState === WebSocket.OPEN || ws.readyState === WebSocket.CONNECTING) {
      ws.close();
    }
  }
  const btn = document.getElementById("btn-ping-toggle");
  btn.textContent = "Iniciar monitor";
  btn.classList.remove("btn-danger");
  btn.classList.add("btn-primary");
}

async function handleRunMtr() {
  const target = (document.getElementById("mtr-target-input").value || "").trim();
  const maxHops = Number(document.getElementById("mtr-max-hops").value || 15);
  const probes = Number(document.getElementById("mtr-probes").value || 3);
  if (!target) {
    showToast("Introduce un destino para el traceroute.");
    return;
  }

  const btn = document.getElementById("btn-run-mtr");
  btn.disabled = true;
  btn.textContent = "Trazando saltos...";

  try {
    const res = await api.runTraceroute(target, maxHops, probes, true);
    state.traceroute = res;

    document.getElementById("mtr-warnings").innerHTML = (res.warnings || [])
      .map((w) => `<div class="callout callout-warn">${escapeHtml(w)}</div>`)
      .join("");

    renderL3HopDiagram(document.getElementById("mtr-diagram"), res.hops, res.target);

    const tbody = document.getElementById("mtr-tbody");
    if (!res.hops || res.hops.length === 0) {
      tbody.innerHTML = '<tr><td colspan="8" class="empty-cell">No se obtuvieron saltos.</td></tr>';
    } else {
      tbody.innerHTML = res.hops
        .map((h) => {
          const lossCls = h.loss_pct >= 50 ? "status-fault" : h.loss_pct > 0 ? "status-warn" : "status-ok";
          const identity = [
            h.hostname ? escapeHtml(h.hostname) : "",
            h.mac ? `<span class="mono muted">${escapeHtml(h.mac)}</span> (${escapeHtml(h.vendor || "Desconocido")})` : "",
          ]
            .filter(Boolean)
            .join(" · ");
          return `
            <tr>
              <td class="mono"><strong>${h.hop}</strong></td>
              <td class="mono">${escapeHtml(h.ip || "* * *")}</td>
              <td>${identity || '<span class="muted">—</span>'}</td>
              <td><span class="status-chip ${lossCls}">${h.loss_pct}%</span></td>
              <td class="mono">${formatMs(h.last_ms)}</td>
              <td class="mono"><strong>${formatMs(h.avg_ms)}</strong></td>
              <td class="mono">${h.min_ms != null ? `${h.min_ms} / ${h.max_ms} ms` : "—"}</td>
              <td class="mono">${formatMs(h.jitter_ms)}</td>
            </tr>
          `;
        })
        .join("");
    }
    showToast(`Traceroute completado: ${res.total_hops} saltos (${res.reached ? "destino alcanzado" : "parcial"}).`);
  } catch (err) {
    showToast(`Error en traceroute: ${err.message}`);
  } finally {
    btn.disabled = false;
    btn.textContent = "Lanzar Traceroute";
  }
}

// ---------------------------------------------------------------------------
// Traza de saltos L2 entre switches (SNMP)
// ---------------------------------------------------------------------------

async function handleSnmpTrace(e) {
  e.preventDefault();
  const payload = {
    seed_switch_ip: document.getElementById("snmp-seed-ip").value.trim(),
    target: document.getElementById("snmp-target").value.trim(),
    community: document.getElementById("snmp-community").value.trim() || "public",
    port: Number(document.getElementById("snmp-port").value || 161),
    max_hops: Number(document.getElementById("snmp-max-hops").value || 10),
  };

  const btn = document.getElementById("btn-snmp-trace");
  btn.disabled = true;
  btn.textContent = "Consultando switches...";

  try {
    const res = await api.traceSnmpL2(payload);
    state.snmpTrace = res;

    document.getElementById("snmp-warnings").innerHTML = (res.warnings || [])
      .map((w) => `<div class="callout callout-warn">${escapeHtml(w)}</div>`)
      .join("");

    const banner = document.getElementById("snmp-summary-banner");
    if (res.reached_endpoint_port) {
      banner.className = "callout callout-ok mt-md";
      banner.innerHTML = `
        <strong>Equipo localizado tras ${res.total_switch_hops} salto(s) L2:</strong>
        MAC <code class="mono">${escapeHtml(res.target_mac)}</code> (${escapeHtml(res.target_vendor || "Desconocido")})
        pinchada en <strong>${escapeHtml(res.endpoint_switch)}</strong> → puerto <strong class="mono">${escapeHtml(res.endpoint_port)}</strong>.
      `;
      banner.classList.remove("hidden");
    } else if (res.hops.length > 0) {
      banner.className = "callout callout-warn mt-md";
      banner.textContent = `Se recorrieron ${res.total_switch_hops} switch(es), pero no se pudo confirmar el puerto final de acceso.`;
      banner.classList.remove("hidden");
    } else {
      banner.classList.add("hidden");
    }

    renderSnmpTopology(document.getElementById("snmp-topology"), res);

    const tbody = document.getElementById("snmp-tbody");
    if (!res.hops || res.hops.length === 0) {
      tbody.innerHTML = '<tr><td colspan="9" class="empty-cell">Sin saltos L2 devueltos.</td></tr>';
    } else {
      tbody.innerHTML = res.hops
        .map((sh) => {
          const errs = `${sh.egress_in_errors ?? 0} / ${sh.egress_out_errors ?? 0}`;
          const errStyle = (sh.egress_in_errors || 0) + (sh.egress_out_errors || 0) > 0 ? "color:var(--fault);font-weight:700" : "";
          const nextDesc =
            sh.next_hop_type === "switch"
              ? `<strong>${escapeHtml(sh.next_device_name || sh.next_device_ip)}</strong> (${escapeHtml(sh.next_device_port || "trunk")})`
              : sh.next_hop_type === "endpoint"
                ? `<span class="status-chip status-ok">Puerto final · ${escapeHtml(sh.next_device_name || "Endpoint")}</span>`
                : `<span class="status-chip status-fault">${escapeHtml(sh.next_hop_type)}</span>`;
          return `
            <tr>
              <td class="mono"><strong>${sh.hop_index}</strong></td>
              <td><strong>${escapeHtml(sh.sys_name || "—")}</strong></td>
              <td class="mono">${escapeHtml(sh.switch_ip)}</td>
              <td class="mono"><strong>${escapeHtml(sh.egress_port || "—")}</strong></td>
              <td class="mono">${sh.egress_speed_mbps ? escapeHtml(formatSpeed(sh.egress_speed_mbps)) : "—"}</td>
              <td class="mono">${sh.vlan_id ?? "—"}</td>
              <td class="mono" style="${errStyle}">${errs}</td>
              <td class="mono">${escapeHtml(sh.discovery_protocol)}</td>
              <td>${nextDesc}</td>
            </tr>
          `;
        })
        .join("");
    }
  } catch (err) {
    showToast(`Error en traza SNMP: ${err.message}`);
  } finally {
    btn.disabled = false;
    btn.textContent = "Trazar saltos L2";
  }
}

// ---------------------------------------------------------------------------
// Auto-Test 1-Clic (Capa 1 -> IP/DHCP -> Gateway -> DNS -> WAN)
// ---------------------------------------------------------------------------

async function handleRunAutoTest() {
  const iface = state.selectedInterface;
  if (!iface) {
    showToast("Selecciona una interfaz primero.");
    return;
  }
  const btn = document.getElementById("btn-run-autotest");
  btn.disabled = true;
  btn.textContent = "Ejecutando Auto-Test...";

  try {
    const res = await api.runAutoTest(iface);
    state.autotest = res;

    const panel = document.getElementById("autotest-panel");
    panel.classList.remove("hidden");

    const overallMap = {
      pass: ["Punto de red OK", "status-ok"],
      warn: ["OK con avisos", "status-warn"],
      fail: ["Fallos detectados", "status-fault"],
    };
    const [oLabel, oCls] = overallMap[res.overall_status] || ["—", "status-neutral"];
    const badge = document.getElementById("autotest-overall-badge");
    badge.textContent = `${oLabel} · ${res.duration_ms} ms`;
    badge.className = `status-chip ${oCls}`;

    document.getElementById("autotest-meta").textContent = [
      `Interfaz ${res.interface}`,
      res.dhcp_server ? `DHCP ${res.dhcp_server}` : null,
      res.public_ip ? `WAN ${res.public_ip}` : null,
    ]
      .filter(Boolean)
      .join(" · ");

    const grid = document.getElementById("autotest-steps-grid");
    grid.innerHTML = (res.steps || [])
      .map((s) => {
        const cls = s.status === "pass" ? "is-pass" : s.status === "warn" ? "is-warn" : s.status === "fail" ? "is-fail" : "";
        const chipCls = s.status === "pass" ? "status-ok" : s.status === "warn" ? "status-warn" : s.status === "fail" ? "status-fault" : "status-neutral";
        const chipTxt = s.status === "pass" ? "OK" : s.status === "warn" ? "AVISO" : s.status === "fail" ? "FALLO" : "OMITIDO";
        const msTxt = s.latency_ms != null ? `<span class="mono muted" style="font-size:11px">${s.latency_ms} ms</span>` : "";
        return `
          <div class="autotest-card ${cls}">
            <div class="autotest-card-head">
              <span class="autotest-card-title">${escapeHtml(s.name)}</span>
              <span class="status-chip ${chipCls}">${chipTxt}</span>
            </div>
            <div class="autotest-card-summary">${escapeHtml(s.summary)}</div>
            ${msTxt}
          </div>
        `;
      })
      .join("");

    showToast(`Auto-Test completado (${oLabel}).`);
  } catch (err) {
    showToast(`Error en Auto-Test: ${err.message}`);
  } finally {
    btn.disabled = false;
    btn.textContent = "Auto-Test 1-Clic";
  }
}

// ---------------------------------------------------------------------------
// Inspector completo de puertos de un switch por SNMP
// ---------------------------------------------------------------------------

async function handleSnmpPorts() {
  const switchIp = (document.getElementById("snmp-seed-ip")?.value || "").trim();
  const community = (document.getElementById("snmp-community")?.value || "public").trim();
  const port = Number(document.getElementById("snmp-port")?.value || 161);

  if (!switchIp) {
    showToast("Introduce primero la IP del switch arriba.");
    return;
  }

  const btn = document.getElementById("btn-snmp-ports");
  btn.disabled = true;
  btn.textContent = "Leyendo puertos...";

  try {
    const res = await api.inspectSwitchPorts({
      switch_ip: switchIp,
      community,
      port,
      timeout_sec: 2.0,
    });
    state.snmpPorts = res;
    document.getElementById("snmp-ports-warnings").innerHTML = (res.warnings || [])
      .map((w) => `<div class="callout callout-warn">${escapeHtml(w)}</div>`)
      .join("");
    document.getElementById("snmp-ports-meta").textContent = res.sys_name
      ? `${res.sys_name} (${res.switch_ip}) · ${res.up_ports}/${res.total_ports} puertos UP · ${res.error_ports} con errores físicos`
      : `Sin respuesta desde ${switchIp}`;
    renderSnmpPortsTable();
    showToast(`Leídos ${res.total_ports} puertos de ${res.sys_name || switchIp}.`);
  } catch (err) {
    showToast(`Error consultando puertos SNMP: ${err.message}`);
  } finally {
    btn.disabled = false;
    btn.textContent = "Consultar puertos del switch";
  }
}

function renderSnmpPortsTable() {
  const tbody = document.getElementById("snmp-ports-tbody");
  if (!tbody) return;
  const data = state.snmpPorts;
  if (!data || !data.ports || data.ports.length === 0) {
    tbody.innerHTML = '<tr><td colspan="6" class="empty-cell">Sin puertos cargados.</td></tr>';
    return;
  }

  const onlyUp = document.getElementById("snmp-ports-only-up")?.checked;
  const onlyErrors = document.getElementById("snmp-ports-only-errors")?.checked;

  const list = data.ports.filter((p) => {
    if (onlyUp && p.oper_status !== "up") return false;
    if (onlyErrors && p.in_errors + p.out_errors === 0) return false;
    return true;
  });

  if (list.length === 0) {
    tbody.innerHTML = '<tr><td colspan="6" class="empty-cell">Ningún puerto coincide con los filtros activos.</td></tr>';
    return;
  }

  tbody.innerHTML = list
    .map((p) => {
      const operBadge =
        p.oper_status === "up"
          ? '<span class="status-chip status-ok">UP</span>'
          : '<span class="status-chip status-neutral">DOWN</span>';
      const hasErr = p.in_errors + p.out_errors > 0;
      const errHtml = hasErr
        ? `<span class="status-chip status-fault">${p.in_errors} / ${p.out_errors}</span>`
        : `<span class="mono muted">0 / 0</span>`;
      const nbHtml = p.neighbor_name
        ? `<strong>${escapeHtml(p.neighbor_name)}</strong> ${p.neighbor_port ? `<span class="mono muted">(${escapeHtml(p.neighbor_port)})</span>` : ""} <span class="muted">[${escapeHtml(p.neighbor_protocol || "L2")}]</span>`
        : '<span class="muted">—</span>';
      return `
        <tr>
          <td class="mono"><strong>${escapeHtml(p.name)}</strong></td>
          <td>${escapeHtml(p.alias || "—")}</td>
          <td>${operBadge} <span class="muted" style="font-size:11.5px">${escapeHtml(p.admin_status || "")}</span></td>
          <td class="mono">${p.speed_mbps ? escapeHtml(formatSpeed(p.speed_mbps)) : "—"}</td>
          <td>${errHtml}</td>
          <td>${nbHtml}</td>
        </tr>
      `;
    })
    .join("");
}

// ---------------------------------------------------------------------------
// Escáner de puertos TCP + Banners/TLS, DNS y Wake-on-LAN
// ---------------------------------------------------------------------------

async function handlePortScan(e) {
  e.preventDefault();
  const target = (document.getElementById("ports-target").value || "").trim();
  const profile = document.getElementById("ports-profile").value || "infra";
  const customPorts = document.getElementById("ports-custom").value || null;
  const grabBanners = document.getElementById("ports-banners").checked;

  const btn = document.getElementById("btn-scan-ports");
  btn.disabled = true;
  btn.textContent = "Escaneando puertos...";

  try {
    const res = await api.scanPorts({
      target,
      profile,
      custom_ports: customPorts,
      grab_banners: grabBanners,
    });
    state.portScan = res;

    document.getElementById("ports-meta-desc").textContent =
      `${res.open_ports.length} puertos abiertos de ${res.scanned_count} probados en ${res.resolved_ip || res.target}${res.hostname ? ` (${res.hostname})` : ""} · ${res.duration_ms} ms`;

    document.getElementById("ports-warnings").innerHTML = (res.warnings || [])
      .map((w) => `<div class="callout callout-warn">${escapeHtml(w)}</div>`)
      .join("");

    const tbody = document.getElementById("ports-tbody");
    if (!res.open_ports || res.open_ports.length === 0) {
      tbody.innerHTML = '<tr><td colspan="4" class="empty-cell">No se encontraron puertos TCP abiertos en este perfil.</td></tr>';
    } else {
      tbody.innerHTML = res.open_ports
        .map((p) => {
          const details = [
            p.http_title ? `<strong>${escapeHtml(p.http_title)}</strong>` : "",
            p.banner ? `<span class="mono">${escapeHtml(p.banner)}</span>` : "",
            p.tls_subject ? `<span class="muted">TLS: ${escapeHtml(p.tls_subject)}${p.tls_not_after ? ` (expira ${escapeHtml(p.tls_not_after)})` : ""}</span>` : "",
          ]
            .filter(Boolean)
            .join("<br />");
          return `
            <tr>
              <td class="mono"><strong>${p.port}</strong></td>
              <td><span class="status-chip status-ok">${escapeHtml(p.service)}</span></td>
              <td class="mono">${formatMs(p.rtt_ms)}</td>
              <td>${details || '<span class="muted">—</span>'}</td>
            </tr>
          `;
        })
        .join("");
    }
    showToast(`Escaneo finalizado: ${res.open_ports.length} puerto(s) abierto(s).`);
  } catch (err) {
    showToast(`Error en escáner de puertos: ${err.message}`);
  } finally {
    btn.disabled = false;
    btn.textContent = "Escanear puertos";
  }
}

async function handleDnsCheck(e) {
  e.preventDefault();
  const hostname = (document.getElementById("dns-hostname").value || "").trim();
  const servers = (document.getElementById("dns-servers").value || "system, 1.1.1.1, 8.8.8.8")
    .split(",")
    .map((s) => s.trim())
    .filter(Boolean);

  const btn = document.getElementById("btn-dns-check");
  btn.disabled = true;
  btn.textContent = "Consultando...";

  try {
    const res = await api.checkDns(hostname, servers);
    const tbody = document.getElementById("dns-tbody");
    tbody.innerHTML = (res.probes || [])
      .map((p) => {
        const badge = p.success
          ? '<span class="status-chip status-ok">OK</span>'
          : '<span class="status-chip status-fault">Error</span>';
        const val = p.success ? (p.records || []).join(", ") : p.error || "Sin respuesta";
        return `
          <tr>
            <td class="mono"><strong>${escapeHtml(p.server)}</strong></td>
            <td>${badge}</td>
            <td class="mono">${formatMs(p.latency_ms)}</td>
            <td class="mono">${escapeHtml(val)}</td>
          </tr>
        `;
      })
      .join("");
    showToast(`Comprobación DNS para ${res.hostname} completada.`);
  } catch (err) {
    showToast(`Error en prueba DNS: ${err.message}`);
  } finally {
    btn.disabled = false;
    btn.textContent = "Probar DNS";
  }
}

async function handleSendWol(e) {
  e.preventDefault();
  const mac = (document.getElementById("wol-mac").value || "").trim();
  const broadcast = (document.getElementById("wol-broadcast").value || "255.255.255.255").trim();
  const port = Number(document.getElementById("wol-port").value || 9);

  const btn = document.getElementById("btn-send-wol");
  const box = document.getElementById("wol-result");
  btn.disabled = true;

  try {
    const res = await api.sendWol(mac, broadcast, port);
    box.textContent = res.message;
    box.className = `callout mt-md ${res.success ? "callout-ok" : "callout-fault"}`;
    box.classList.remove("hidden");
    showToast(res.success ? `Magic Packet enviado a ${res.mac}.` : res.message);
  } catch (err) {
    showToast(`Error Wake-on-LAN: ${err.message}`);
  } finally {
    btn.disabled = false;
  }
}

// ---------------------------------------------------------------------------
// Exportar informe Markdown
// ---------------------------------------------------------------------------

async function handleExportReport() {
  try {
    const payload = {
      hostname: state.overview?.hostname || "N/D",
      os_name: state.overview?.os_name || "N/D",
      interface: state.selectedInterface || "N/D",
      cable: state.cableResult,
      autotest: state.autotest,
      neighbors: state.neighbors,
      arp_entries: state.arpEntries,
      traceroute: state.traceroute,
      snmp_trace: state.snmpTrace,
      port_scan: state.portScan,
    };
    const md = await api.exportMarkdownReport(payload);
    const stamp = new Date().toISOString().slice(0, 19).replace(/[:T]/g, "-");
    downloadTextFile(`the-other-side-${stamp}.md`, md);
    showToast("Informe Markdown descargado.");
  } catch (err) {
    showToast(`No se pudo exportar el informe: ${err.message}`);
  }
}
