/**
 * Utilidades de formateo, seguridad XSS, extracción de MACs y notificaciones.
 */

export function escapeHtml(value) {
  return String(value ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

export function formatSpeed(mbps) {
  if (!mbps || mbps <= 0) return "Sin velocidad";
  if (mbps >= 1000) {
    const gbps = mbps / 1000;
    return Number.isInteger(gbps) ? `${gbps} Gbps` : `${gbps.toFixed(1)} Gbps`;
  }
  return `${mbps} Mbps`;
}

export function formatDuplex(duplex) {
  if (duplex === "full") return "Full-Duplex";
  if (duplex === "half") return "Half-Duplex";
  return "Desconocido";
}

export function formatMs(val) {
  if (val === null || val === undefined || Number.isNaN(Number(val))) return "—";
  return `${Number(val).toFixed(2)} ms`;
}

/**
 * Extrae direcciones MAC o prefijos OUI de cualquier texto pegado (incluyendo tablas Cisco/Aruba/Linux).
 */
export function extractMacCandidates(text) {
  if (!text) return [];
  const regex =
    /\b(?:[0-9a-fA-F]{2}[:-]){5}[0-9a-fA-F]{2}\b|\b(?:[0-9a-fA-F]{4}\.){2}[0-9a-fA-F]{4}\b|\b[0-9a-fA-F]{12}\b|\b(?:[0-9a-fA-F]{2}[:-]){2}[0-9a-fA-F]{2}\b/g;
  const matches = text.match(regex) || [];
  if (matches.length > 0) {
    return [...new Set(matches)];
  }
  // Si el usuario escribió una sola línea sin separadores estándar, la devolvemos tal cual
  const trimmed = text.trim();
  return trimmed ? [trimmed] : [];
}

export function showToast(message, durationMs = 3200) {
  const region = document.getElementById("toast-region");
  if (!region) return;
  const el = document.createElement("div");
  el.className = "toast";
  el.textContent = message;
  region.appendChild(el);
  setTimeout(() => {
    el.style.opacity = "0";
    el.style.transition = "opacity 0.2s ease";
    setTimeout(() => el.remove(), 220);
  }, durationMs);
}

export async function copyToClipboard(text) {
  try {
    await navigator.clipboard.writeText(text);
    showToast(`Copiado: ${text}`);
  } catch {
    showToast("No se pudo acceder al portapapeles.");
  }
}

export function downloadTextFile(filename, content, mime = "text/markdown;charset=utf-8") {
  const blob = new Blob([content], { type: mime });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  URL.revokeObjectURL(url);
}
