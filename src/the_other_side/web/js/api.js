/**
 * Cliente REST y WebSocket contra el backend FastAPI de The Other Side.
 */

async function requestJson(url, options = {}) {
  const headers = { ...(options.headers || {}) };
  if (options.body && !headers["Content-Type"]) {
    headers["Content-Type"] = "application/json";
  }
  const resp = await fetch(url, {
    ...options,
    headers,
  });
  if (!resp.ok) {
    let detail = `Error HTTP ${resp.status}`;
    try {
      const body = await resp.json();
      if (body.detail) detail = body.detail;
    } catch {
      // ignore parse failure
    }
    throw new Error(detail);
  }
  return resp.json();
}

export const api = {
  getOverview: () => requestJson("/api/overview"),
  getInterfaces: () => requestJson("/api/interfaces"),

  runCableTest: (iface, runTdr = true) =>
    requestJson("/api/cable-test", {
      method: "POST",
      body: JSON.stringify({ interface: iface, run_tdr: runTdr }),
    }),

  lookupMac: (mac, online = true) =>
    requestJson(`/api/mac/lookup?mac=${encodeURIComponent(mac)}&online=${online ? "true" : "false"}`),

  lookupMacBatch: (macs, online = true) =>
    requestJson("/api/mac/batch", {
      method: "POST",
      body: JSON.stringify({ macs, online }),
    }),

  syncIeeeOui: () =>
    requestJson("/api/mac/sync-ieee", { method: "POST" }),

  listenNeighbors: (iface, durationSec = 20) =>
    requestJson("/api/neighbors/listen", {
      method: "POST",
      body: JSON.stringify({ interface: iface, duration_sec: durationSec }),
    }),

  scanArp: (iface, active = false, online = true) => {
    const params = new URLSearchParams({
      active: active ? "true" : "false",
      online: online ? "true" : "false",
    });
    if (iface) params.set("interface", iface);
    return requestJson(`/api/arp?${params.toString()}`);
  },

  runTraceroute: (target, maxHops = 15, probesPerHop = 3, resolveNames = true) =>
    requestJson("/api/traceroute", {
      method: "POST",
      body: JSON.stringify({
        target,
        max_hops: maxHops,
        probes_per_hop: probesPerHop,
        resolve_names: resolveNames,
      }),
    }),

  runAutoTest: (iface, dnsDomain = "cloudflare.com", checkPublicIp = true) =>
    requestJson("/api/autotest", {
      method: "POST",
      body: JSON.stringify({
        interface: iface,
        dns_test_domain: dnsDomain,
        check_public_ip: checkPublicIp,
      }),
    }),

  scanPorts: (payload) =>
    requestJson("/api/ports/scan", {
      method: "POST",
      body: JSON.stringify(payload),
    }),

  checkDns: (hostname, servers) =>
    requestJson("/api/dns/check", {
      method: "POST",
      body: JSON.stringify({ hostname, servers }),
    }),

  sendWol: (mac, broadcastIp = "255.255.255.255", port = 9) =>
    requestJson("/api/tools/wol", {
      method: "POST",
      body: JSON.stringify({ mac, broadcast_ip: broadcastIp, port }),
    }),

  traceSnmpL2: (payload) =>
    requestJson("/api/snmp/trace", {
      method: "POST",
      body: JSON.stringify(payload),
    }),

  inspectSwitchPorts: (payload) =>
    requestJson("/api/snmp/ports", {
      method: "POST",
      body: JSON.stringify(payload),
    }),

  exportMarkdownReport: async (payload) => {
    const resp = await fetch("/api/report/markdown", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    });
    if (!resp.ok) throw new Error(`Error exportando informe (${resp.status})`);
    return resp.text();
  },

  buildPingWsUrl: (target, intervalSec) => {
    const proto = window.location.protocol === "https:" ? "wss:" : "ws:";
    return `${proto}//${window.location.host}/ws/ping?target=${encodeURIComponent(target)}&interval=${encodeURIComponent(intervalSec)}`;
  },
};
