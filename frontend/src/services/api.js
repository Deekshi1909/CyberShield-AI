const host = typeof window !== "undefined" ? window.location.hostname : "127.0.0.1";
const isLocalHost = host === "127.0.0.1" || host === "localhost";
const API_BASE = isLocalHost
  ? import.meta.env.VITE_API_BASE_URL || "http://127.0.0.1:8000"
  : `http://${host}:8000`;
const WS_URL = isLocalHost
  ? import.meta.env.VITE_WS_URL || "ws://127.0.0.1:8000/ws/live"
  : `ws://${host}:8000/ws/live`;

async function request(path, options = {}) {
  const res = await fetch(`${API_BASE}${path}`, {
    headers: { "Content-Type": "application/json", ...(options.headers || {}) },
    ...options,
  });
  if (!res.ok) {
    let detail = `HTTP ${res.status}`;
    try {
      const err = await res.json();
      detail = err.detail || detail;
    } catch {
      // ignore json parse error
    }
    throw new Error(detail);
  }
  return res.json();
}

export const api = {
  API_BASE,
  WS_URL,
  getHealth: () => request("/api/health"),
  getDashboardSummary: () => request("/api/dashboard/summary"),
  startSimulator: () => request("/api/simulator/start", { method: "POST" }),
  stopSimulator: () => request("/api/simulator/stop", { method: "POST" }),
  updateSimulatorConfig: (cfg) =>
    request("/api/simulator/config", { method: "POST", body: JSON.stringify(cfg) }),
  generateOnce: (scenario = null) =>
    request("/api/simulator/generate-once", {
      method: "POST",
      body: JSON.stringify({ scenario }),
    }),
  // Device 1 Network Sensor APIs
  getSensorInterfaces: () => request("/api/sensor/interfaces"),
  getSensorStatus: () => request("/api/sensor/status"),
  startSensor: (cfg) =>
    request("/api/sensor/start", { method: "POST", body: JSON.stringify(cfg) }),
  stopSensor: () => request("/api/sensor/stop", { method: "POST" }),
  // Lab Test Runs & Logs
  listTestRuns: () => request("/api/tests/runs"),
  getLabLogs: () => request("/api/lab/logs"),
  getLabInfo: () => request("/api/lab/info"),
  // Telemetry & Alerts
  listTraffic: (limit = 80, attacksOnly = false, evidenceSource = "ALL") =>
    request(
      `/api/traffic?limit=${limit}&attacks_only=${attacksOnly}&evidence_source=${encodeURIComponent(
        evidenceSource
      )}`
    ),
  listAlerts: (params = {}) => {
    const qs = new URLSearchParams();
    if (params.limit) qs.set("limit", params.limit);
    if (params.category) qs.set("category", params.category);
    if (params.risk_level) qs.set("risk_level", params.risk_level);
    if (params.evidence_source) qs.set("evidence_source", params.evidence_source);
    return request(`/api/alerts?${qs.toString()}`);
  },
  getAlertDetail: (alertId) => request(`/api/alerts/${encodeURIComponent(alertId)}`),
  investigateAlert: (alertId, payload) =>
    request(`/api/alerts/${encodeURIComponent(alertId)}/investigate`, {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  listCorrelations: () => request("/api/correlations"),
  listBlockchainAudit: () => request("/api/blockchain/audit"),
  verifyIntegrity: (alertId) =>
    request(`/api/blockchain/verify/${encodeURIComponent(alertId)}`, { method: "POST" }),
  tamperTest: (alertId, payload = {}) =>
    request(`/api/blockchain/tamper-test/${encodeURIComponent(alertId)}`, {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  getAnalytics: () => request("/api/analytics"),
  getExportCsvUrl: () => `${API_BASE}/api/reports/export`,
};
