/**
 * Visualizadores gráficos de precisión:
 * 1. Mapa SVG de 4 pares RJ-45 (TDR / estado heurístico)
 * 2. Gráfica Canvas de latencia y jitter en vivo
 * 3. Diagrama SVG de saltos L3 (MTR) y saltos L2 entre switches (SNMP)
 */

import { escapeHtml } from "./utils.js";

const T568B_COLORS = ["#f97316", "#16a34a", "#2563eb", "#92400e"]; // Naranja, Verde, Azul, Marrón

function pairStatusStyle(status) {
  switch (status) {
    case "ok":
      return { stroke: "var(--ok)", badge: "status-ok", broken: false };
    case "open":
    case "short_same_pair":
    case "short_cross_pair":
      return { stroke: "var(--fault)", badge: "status-fault", broken: true };
    case "abnormal":
      return { stroke: "var(--warn)", badge: "status-warn", broken: false };
    default:
      return { stroke: "var(--border-strong)", badge: "status-neutral", broken: false };
  }
}

export function renderCableWiremap(container, pairs, linkDetected) {
  if (!container) return;
  const list = pairs && pairs.length ? pairs : [
    { pair: "Par A (Tx/Bi_DA)", pins: "1-2", status: "unknown", status_label: "Sin analizar", fault_length_m: null },
    { pair: "Par B (Rx/Bi_DB)", pins: "3-6", status: "unknown", status_label: "Sin analizar", fault_length_m: null },
    { pair: "Par C (Bi_DC)", pins: "4-5", status: "unknown", status_label: "Sin analizar", fault_length_m: null },
    { pair: "Par D (Bi_DD)", pins: "7-8", status: "unknown", status_label: "Sin analizar", fault_length_m: null },
  ];

  const rowsSvg = list
    .map((p, idx) => {
      const y = 34 + idx * 42;
      const st = pairStatusStyle(p.status);
      const wireColor = T568B_COLORS[idx] || "#64748b";
      const distLabel =
        p.fault_length_m !== null && p.fault_length_m !== undefined
          ? `Fallo ~${Number(p.fault_length_m).toFixed(1)} m`
          : p.status === "ok"
            ? "Continuidad OK"
            : p.status === "abnormal"
              ? "Revisar par"
              : p.status === "unknown"
                ? "—"
                : "Fallo detectado";

      const lineMarkup = st.broken
        ? `
          <line x1="126" y1="${y}" x2="255" y2="${y}" stroke="${st.stroke}" stroke-width="3" stroke-linecap="round" />
          <line x1="305" y1="${y}" x2="434" y2="${y}" stroke="${st.stroke}" stroke-width="2" stroke-dasharray="5 5" opacity="0.55" />
          <g transform="translate(280, ${y})">
            <circle r="11" fill="var(--fault-bg)" stroke="var(--fault)" stroke-width="1.8" />
            <line x1="-4" y1="-4" x2="4" y2="4" stroke="var(--fault)" stroke-width="2" />
            <line x1="4" y1="-4" x2="-4" y2="4" stroke="var(--fault)" stroke-width="2" />
          </g>
        `
        : `
          <line x1="126" y1="${y}" x2="434" y2="${y}" stroke="${st.stroke}" stroke-width="${p.status === "ok" ? 3 : 2}" stroke-dasharray="${p.status === "unknown" ? "4 4" : "none"}" stroke-linecap="round" />
        `;

      return `
        <g>
          <circle cx="116" cy="${y}" r="4.5" fill="${wireColor}" />
          <text x="14" y="${y - 4}" fill="var(--ink-primary)" font-size="11.5" font-weight="600" font-family="var(--font-sans)">${escapeHtml(p.pair)}</text>
          <text x="14" y="${y + 10}" fill="var(--ink-muted)" font-size="10.5" font-family="var(--font-mono)">Pines ${escapeHtml(p.pins)}</text>
          ${lineMarkup}
          <circle cx="444" cy="${y}" r="4.5" fill="${linkDetected && p.status === "ok" ? wireColor : "var(--border-strong)"}" />
          <text x="458" y="${y + 4}" fill="${st.broken ? "var(--fault)" : "var(--ink-secondary)"}" font-size="11" font-weight="600" font-family="var(--font-mono)">${escapeHtml(distLabel)}</text>
        </g>
      `;
    })
    .join("");

  container.innerHTML = `
    <svg viewBox="0 0 600 202" class="wiremap-svg" role="img" aria-label="Diagrama de los 4 pares Ethernet RJ-45">
      <rect x="108" y="10" width="16" height="176" rx="4" fill="var(--bg-subtle)" stroke="var(--border-strong)" />
      <rect x="436" y="10" width="16" height="176" rx="4" fill="var(--bg-subtle)" stroke="var(--border-strong)" />
      <text x="116" y="196" text-anchor="middle" fill="var(--ink-muted)" font-size="9.5" font-family="var(--font-mono)">NIC</text>
      <text x="444" y="196" text-anchor="middle" fill="var(--ink-muted)" font-size="9.5" font-family="var(--font-mono)">EXTREMO</text>
      ${rowsSvg}
    </svg>
    <div class="stack-sm">
      ${list
        .map((p) => {
          const st = pairStatusStyle(p.status);
          const dist =
            p.fault_length_m !== null && p.fault_length_m !== undefined
              ? ` · ${Number(p.fault_length_m).toFixed(1)} m`
              : "";
          return `
            <div class="info-row">
              <span><strong>${escapeHtml(p.pair)}</strong> <span class="mono muted">(pines ${escapeHtml(p.pins)})</span></span>
              <span class="status-chip ${st.badge}">${escapeHtml(p.status_label)}${escapeHtml(dist)}</span>
            </div>
          `;
        })
        .join("")}
    </div>
  `;
}

/**
 * Gráfica Canvas de latencia en vivo (RTT ms + pérdidas).
 */
export class PingLatencyChart {
  constructor(canvas) {
    this.canvas = canvas;
    this.ctx = canvas.getContext("2d");
    this.samples = [];
    this.maxPoints = 60;
    this.draw();
  }

  reset() {
    this.samples = [];
    this.draw();
  }

  push(sample) {
    this.samples.push(sample);
    if (this.samples.length > this.maxPoints) {
      this.samples.shift();
    }
    this.draw();
  }

  draw() {
    const canvas = this.canvas;
    const ctx = this.ctx;
    if (!canvas || !ctx) return;

    const dpr = window.devicePixelRatio || 1;
    const rect = canvas.getBoundingClientRect();
    const width = Math.max(300, Math.floor(rect.width || 640));
    const height = 210;

    if (canvas.width !== width * dpr || canvas.height !== height * dpr) {
      canvas.width = width * dpr;
      canvas.height = height * dpr;
    }

    ctx.save();
    ctx.scale(dpr, dpr);
    ctx.clearRect(0, 0, width, height);

    const styles = getComputedStyle(document.documentElement);
    const inkMuted = styles.getPropertyValue("--ink-muted").trim() || "#64748b";
    const hairline = styles.getPropertyValue("--border-hairline").trim() || "#dce2ec";
    const accent = styles.getPropertyValue("--accent").trim() || "#1d4ed8";
    const fault = styles.getPropertyValue("--fault").trim() || "#b91c1c";
    const ok = styles.getPropertyValue("--ok").trim() || "#047857";

    const padL = 52;
    const padR = 16;
    const padT = 16;
    const padB = 26;
    const plotW = width - padL - padR;
    const plotH = height - padT - padB;

    const validRtts = this.samples.filter((s) => s.success && s.rtt_ms != null).map((s) => s.rtt_ms);
    const maxVal = validRtts.length ? Math.max(10, Math.ceil(Math.max(...validRtts) * 1.25)) : 50;

    // Líneas guía horizontales
    ctx.strokeStyle = hairline;
    ctx.lineWidth = 1;
    ctx.font = "11px JetBrains Mono, monospace";
    ctx.fillStyle = inkMuted;
    ctx.textAlign = "right";

    const steps = 4;
    for (let i = 0; i <= steps; i++) {
      const y = padT + (plotH * i) / steps;
      const val = maxVal * (1 - i / steps);
      ctx.beginPath();
      ctx.moveTo(padL, y);
      ctx.lineTo(width - padR, y);
      ctx.stroke();
      ctx.fillText(`${val.toFixed(0)}ms`, padL - 7, y + 4);
    }

    if (this.samples.length === 0) {
      ctx.textAlign = "center";
      ctx.font = "12.5px Inter, sans-serif";
      ctx.fillText("Pulsa «Iniciar monitor» para visualizar latencia y jitter en tiempo real", padL + plotW / 2, padT + plotH / 2);
      ctx.restore();
      return;
    }

    const xFor = (idx) => {
      if (this.samples.length === 1) return padL + plotW;
      return padL + (idx / (this.maxPoints - 1)) * plotW;
    };
    const yFor = (ms) => padT + plotH - Math.min(1, Math.max(0, ms / maxVal)) * plotH;

    // Línea media punteada
    const lastSample = this.samples[this.samples.length - 1];
    if (lastSample && lastSample.avg_ms != null) {
      const yAvg = yFor(lastSample.avg_ms);
      ctx.save();
      ctx.strokeStyle = ok;
      ctx.setLineDash([4, 4]);
      ctx.lineWidth = 1.2;
      ctx.beginPath();
      ctx.moveTo(padL, yAvg);
      ctx.lineTo(width - padR, yAvg);
      ctx.stroke();
      ctx.restore();
    }

    // Barras de paquetes perdidos
    this.samples.forEach((s, idx) => {
      if (!s.success) {
        const x = xFor(idx);
        ctx.fillStyle = fault;
        ctx.globalAlpha = 0.25;
        ctx.fillRect(x - 3, padT, 6, plotH);
        ctx.globalAlpha = 1;
      }
    });

    // Curva de RTT
    ctx.strokeStyle = accent;
    ctx.lineWidth = 2.2;
    ctx.lineJoin = "round";
    ctx.beginPath();
    let started = false;
    this.samples.forEach((s, idx) => {
      if (!s.success || s.rtt_ms == null) {
        started = false;
        return;
      }
      const x = xFor(idx);
      const y = yFor(s.rtt_ms);
      if (!started) {
        ctx.moveTo(x, y);
        started = true;
      } else {
        ctx.lineTo(x, y);
      }
    });
    ctx.stroke();

    // Puntos sobre muestras
    this.samples.forEach((s, idx) => {
      if (s.success && s.rtt_ms != null) {
        const x = xFor(idx);
        const y = yFor(s.rtt_ms);
        ctx.fillStyle = accent;
        ctx.beginPath();
        ctx.arc(x, y, 2.8, 0, Math.PI * 2);
        ctx.fill();
      }
    });

    // Etiquetas eje X (primera y última secuencia)
    ctx.fillStyle = inkMuted;
    ctx.font = "10.5px JetBrains Mono, monospace";
    ctx.textAlign = "left";
    ctx.fillText(`#${this.samples[0].seq}`, padL, height - 6);
    ctx.textAlign = "right";
    ctx.fillText(`#${lastSample.seq} (${lastSample.sent} env.)`, width - padR, height - 6);

    ctx.restore();
  }
}

/**
 * Diagrama horizontal SVG de saltos L3 (Traceroute / MTR).
 */
export function renderL3HopDiagram(container, hops, target) {
  if (!container) return;
  if (!hops || hops.length === 0) {
    container.classList.add("hidden");
    return;
  }
  container.classList.remove("hidden");

  const nodeW = 148;
  const gap = 36;
  const totalW = Math.max(540, 24 + (hops.length + 1) * (nodeW + gap));
  const h = 92;

  const nodes = [
    { title: "Tu equipo", sub: "Origen local", badge: "NIC", isFault: false, isOk: true },
    ...hops.map((hop) => ({
      title: hop.ip || "* * *",
      sub: hop.mac ? `${hop.vendor || "L2"}` : (hop.hostname || `Salto #${hop.hop}`),
      badge: hop.avg_ms != null ? `${hop.avg_ms} ms` : "Timeout",
      isFault: hop.is_timeout || hop.loss_pct >= 50,
      isOk: !hop.is_timeout && hop.loss_pct === 0,
    })),
  ];

  const itemsSvg = nodes
    .map((n, i) => {
      const x = 14 + i * (nodeW + gap);
      const borderColor = n.isFault ? "var(--fault)" : n.isOk ? "var(--ok)" : "var(--warn)";
      const arrow =
        i < nodes.length - 1
          ? `
            <line x1="${x + nodeW}" y1="45" x2="${x + nodeW + gap - 6}" y2="45" stroke="var(--border-strong)" stroke-width="2" />
            <polygon points="${x + nodeW + gap - 7},40 ${x + nodeW + gap},45 ${x + nodeW + gap - 7},50" fill="var(--border-strong)" />
          `
          : "";
      const truncSub = n.sub.length > 20 ? n.sub.slice(0, 19) + "…" : n.sub;
      return `
        ${arrow}
        <g transform="translate(${x}, 10)">
          <rect width="${nodeW}" height="70" rx="8" fill="var(--bg-surface)" stroke="${borderColor}" stroke-width="1.5" />
          <text x="10" y="21" fill="var(--ink-primary)" font-size="11.5" font-weight="700" font-family="var(--font-mono)">${escapeHtml(n.title)}</text>
          <text x="10" y="38" fill="var(--ink-muted)" font-size="10" font-family="var(--font-sans)">${escapeHtml(truncSub)}</text>
          <text x="10" y="57" fill="${borderColor}" font-size="10.5" font-weight="600" font-family="var(--font-mono)">${escapeHtml(n.badge)}</text>
        </g>
      `;
    })
    .join("");

  container.innerHTML = `
    <svg viewBox="0 0 ${totalW} ${h}" width="${totalW}" height="${h}" role="img" aria-label="Mapa de saltos hacia ${escapeHtml(target)}">
      ${itemsSvg}
    </svg>
  `;
}

/**
 * Diagrama SVG de saltos L2 entre switches gestionados (SNMP).
 */
export function renderSnmpTopology(container, data) {
  if (!container) return;
  if (!data || !data.hops || data.hops.length === 0) {
    container.classList.add("hidden");
    return;
  }
  container.classList.remove("hidden");

  const hops = data.hops;
  const hasEndpoint = data.reached_endpoint_port;
  const nodeW = 190;
  const gap = 82;
  const totalBoxes = hops.length + (hasEndpoint ? 1 : 0);
  const totalW = Math.max(580, 24 + totalBoxes * nodeW + Math.max(0, totalBoxes - 1) * gap);
  const h = 118;

  let svgParts = "";

  hops.forEach((sh, i) => {
    const x = 12 + i * (nodeW + gap);
    const hasErr = (sh.egress_in_errors || 0) > 0 || (sh.egress_out_errors || 0) > 0;
    const stroke = sh.next_hop_type === "error" ? "var(--fault)" : hasErr ? "var(--warn)" : "var(--accent)";
    const title = (sh.sys_name || sh.switch_ip).slice(0, 22);
    const portLabel = sh.egress_port ? `${sh.egress_port}` : "Sin puerto";
    const speedLabel = sh.egress_speed_mbps ? `${sh.egress_speed_mbps}M` : "";
    const vlanLabel = sh.vlan_id ? `VLAN ${sh.vlan_id}` : "";

    svgParts += `
      <g transform="translate(${x}, 14)">
        <rect width="${nodeW}" height="88" rx="9" fill="var(--bg-surface)" stroke="${stroke}" stroke-width="1.8" />
        <text x="12" y="23" fill="var(--ink-muted)" font-size="10" font-weight="600" font-family="var(--font-mono)">SWITCH #${sh.hop_index}</text>
        <text x="12" y="42" fill="var(--ink-primary)" font-size="12.5" font-weight="700" font-family="var(--font-sans)">${escapeHtml(title)}</text>
        <text x="12" y="59" fill="var(--ink-secondary)" font-size="11" font-family="var(--font-mono)">${escapeHtml(sh.switch_ip)}</text>
        <text x="12" y="77" fill="${hasErr ? "var(--warn)" : "var(--ok)"}" font-size="10.5" font-weight="600" font-family="var(--font-mono)">${escapeHtml(portLabel)} ${escapeHtml(speedLabel)} ${escapeHtml(vlanLabel)}</text>
      </g>
    `;

    if (i < totalBoxes - 1) {
      const lx1 = x + nodeW;
      const lx2 = x + nodeW + gap - 8;
      const midX = (lx1 + lx2) / 2;
      const linkBadge = sh.discovery_protocol !== "NONE" ? sh.discovery_protocol : "L2";
      svgParts += `
        <line x1="${lx1}" y1="58" x2="${lx2}" y2="58" stroke="var(--border-strong)" stroke-width="2.2" />
        <polygon points="${lx2 - 1},53 ${lx2 + 7},58 ${lx2 - 1},63" fill="var(--border-strong)" />
        <text x="${midX}" y="49" text-anchor="middle" fill="var(--ink-muted)" font-size="10" font-weight="600" font-family="var(--font-mono)">${escapeHtml(linkBadge)}</text>
      `;
    }
  });

  if (hasEndpoint) {
    const x = 12 + hops.length * (nodeW + gap);
    const vendorShort = (data.target_vendor || "Equipo destino").slice(0, 24);
    svgParts += `
      <g transform="translate(${x}, 14)">
        <rect width="${nodeW}" height="88" rx="9" fill="var(--ok-bg)" stroke="var(--ok)" stroke-width="1.8" />
        <text x="12" y="23" fill="var(--ok)" font-size="10" font-weight="700" font-family="var(--font-mono)">EQUIPO FINAL</text>
        <text x="12" y="42" fill="var(--ink-primary)" font-size="12" font-weight="700" font-family="var(--font-mono)">${escapeHtml(data.target_mac || "")}</text>
        <text x="12" y="60" fill="var(--ink-secondary)" font-size="11" font-family="var(--font-sans)">${escapeHtml(vendorShort)}</text>
        <text x="12" y="77" fill="var(--ok)" font-size="10.5" font-weight="600" font-family="var(--font-mono)">En ${escapeHtml(data.endpoint_port || "puerto")}</text>
      </g>
    `;
  }

  container.innerHTML = `
    <svg viewBox="0 0 ${totalW} ${h}" width="${totalW}" height="${h}" role="img" aria-label="Topología de saltos L2 entre switches">
      ${svgParts}
    </svg>
  `;
}
