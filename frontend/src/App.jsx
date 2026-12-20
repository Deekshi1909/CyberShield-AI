import React, { useCallback, useEffect, useRef, useState } from "react";
import {
  Shield,
  LayoutDashboard,
  Radio,
  AlertOctagon,
  BrainCircuit,
  GitBranch,
  Blocks,
  BarChart3,
  Network,
  Crosshair,
  Wifi,
  WifiOff,
} from "lucide-react";
import { api } from "./services/api";
import SimulatorControls from "./components/SimulatorControls";
import DashboardPage from "./pages/DashboardPage";
import LiveMonitoringPage from "./pages/LiveMonitoringPage";
import RealTimeSensorPage from "./pages/RealTimeSensorPage";
import AttackTestingPage from "./pages/AttackTestingPage";
import ThreatDetectionPage from "./pages/ThreatDetectionPage";
import ExplainableAIPage from "./pages/ExplainableAIPage";
import ThreatIntelligencePage from "./pages/ThreatIntelligencePage";
import BlockchainAuditPage from "./pages/BlockchainAuditPage";
import AnalyticsReportsPage from "./pages/AnalyticsReportsPage";

const NAV_ITEMS = [
  { id: "dashboard", label: "Main Dashboard", icon: LayoutDashboard },
  { id: "sensor", label: "Real-Time Sensor", icon: Network },
  { id: "testing", label: "Attack Testing", icon: Crosshair },
  { id: "monitoring", label: "Live Monitoring", icon: Radio },
  { id: "threats", label: "Threat Detection", icon: AlertOctagon },
  { id: "explainable", label: "Explainable AI", icon: BrainCircuit },
  { id: "intelligence", label: "Threat Intelligence", icon: GitBranch },
  { id: "blockchain", label: "Blockchain Audit", icon: Blocks },
  { id: "analytics", label: "Analytics & Reports", icon: BarChart3 },
];

export default function App() {
  const [activeTab, setActiveTab] = useState("dashboard");
  const [summary, setSummary] = useState(null);
  const [simulator, setSimulator] = useState({
    is_running: false,
    interval_seconds: 3.0,
    attack_probability: 0.35,
    manual_scenario: null,
  });
  const [sensor, setSensor] = useState({ is_running: false });
  const [interfaces, setInterfaces] = useState([]);
  const [testRuns, setTestRuns] = useState([]);
  const [labLogs, setLabLogs] = useState({ auth_logs: [], sqli_logs: [] });
  const [blockchain, setBlockchain] = useState({ connected: false });
  const [traffic, setTraffic] = useState([]);
  const [alerts, setAlerts] = useState([]);
  const [selectedAlert, setSelectedAlert] = useState(null);
  const [correlations, setCorrelations] = useState([]);
  const [auditData, setAuditData] = useState(null);
  const [analytics, setAnalytics] = useState(null);
  const [wsConnected, setWsConnected] = useState(false);
  const [busy, setBusy] = useState(false);
  const [errorBanner, setErrorBanner] = useState(null);

  const wsRef = useRef(null);

  const refreshInitial = useCallback(async () => {
    try {
      const [dash, alertRes, trafficRes, ifaceRes, testRes, logRes] = await Promise.all([
        api.getDashboardSummary(),
        api.listAlerts({ limit: 100 }),
        api.listTraffic(100),
        api.getSensorInterfaces(),
        api.listTestRuns(),
        api.getLabLogs(),
      ]);
      setSummary(dash.summary);
      setSimulator(dash.simulator);
      if (dash.sensor) setSensor(dash.sensor);
      setBlockchain(dash.blockchain);
      setAlerts(alertRes.items || []);
      setTraffic([...(trafficRes.items || [])].reverse());
      setInterfaces(ifaceRes.interfaces || []);
      setTestRuns(testRes.items || []);
      setLabLogs(logRes);
      setErrorBanner(null);
    } catch (err) {
      setErrorBanner(`Backend unreachable: ${err.message}`);
    }
  }, []);

  const refreshTabSpecific = useCallback(async (tab) => {
    try {
      if (tab === "intelligence") {
        const res = await api.listCorrelations();
        setCorrelations(res.items || []);
      } else if (tab === "blockchain") {
        const res = await api.listBlockchainAudit();
        setAuditData(res);
      } else if (tab === "analytics") {
        const res = await api.getAnalytics();
        setAnalytics(res);
      } else if (tab === "sensor") {
        const res = await api.getSensorInterfaces();
        setInterfaces(res.interfaces || []);
        if (res.status) setSensor(res.status);
      } else if (tab === "testing") {
        const [tRes, lRes] = await Promise.all([api.listTestRuns(), api.getLabLogs()]);
        setTestRuns(tRes.items || []);
        setLabLogs(lRes);
      }
    } catch (err) {
      setErrorBanner(err.message);
    }
  }, []);

  useEffect(() => {
    refreshInitial();
  }, [refreshInitial]);

  useEffect(() => {
    refreshTabSpecific(activeTab);
  }, [activeTab, refreshTabSpecific]);

  // Live WebSocket subscription
  useEffect(() => {
    let closed = false;
    let reconnectTimer = null;

    function connectWs() {
      if (closed) return;
      const ws = new WebSocket(api.WS_URL);
      wsRef.current = ws;

      ws.onopen = () => {
        setWsConnected(true);
      };

      ws.onmessage = (event) => {
        try {
          const msg = JSON.parse(event.data);
          if (msg.type === "CONNECTED") {
            if (msg.simulator) setSimulator(msg.simulator);
            if (msg.sensor) setSensor(msg.sensor);
            if (msg.blockchain) setBlockchain(msg.blockchain);
          } else if (msg.type === "SIMULATOR_STATUS") {
            setSimulator(msg.simulator);
          } else if (msg.type === "SENSOR_STATUS") {
            if (msg.sensor) setSensor(msg.sensor);
          } else if (msg.type === "TEST_RUN_UPDATE" && msg.test_run) {
            setTestRuns((prev) => {
              const others = prev.filter((r) => r.test_id !== msg.test_run.test_id);
              return [msg.test_run, ...others].slice(0, 30);
            });
          } else if (msg.type === "LIVE_EVENT" && msg.payload) {
            const { traffic: newTraffic, alert: newAlert, summary: newSummary } = msg.payload;
            if (newSummary) setSummary(newSummary);
            if (msg.simulator) setSimulator(msg.simulator);
            if (msg.sensor) setSensor(msg.sensor);
            if (newTraffic) {
              setTraffic((prev) => [...prev.slice(-119), newTraffic]);
            }
            if (newAlert) {
              setAlerts((prev) => [newAlert, ...prev].slice(0, 120));
              setSelectedAlert((cur) => cur || newAlert);
            }
            if (activeTab === "blockchain") {
              api.listBlockchainAudit().then(setAuditData).catch(() => {});
            } else if (activeTab === "intelligence") {
              api.listCorrelations().then((r) => setCorrelations(r.items || [])).catch(() => {});
            } else if (activeTab === "analytics") {
              api.getAnalytics().then(setAnalytics).catch(() => {});
            } else if (activeTab === "testing") {
              api.getLabLogs().then(setLabLogs).catch(() => {});
            }
          } else if (msg.type === "INTEGRITY_RESULT") {
            api.listBlockchainAudit().then(setAuditData).catch(() => {});
            api.listAlerts({ limit: 100 }).then((r) => setAlerts(r.items || [])).catch(() => {});
          }
        } catch {
          // ignore malformed frames
        }
      };

      ws.onclose = () => {
        setWsConnected(false);
        if (!closed) {
          reconnectTimer = setTimeout(connectWs, 3000);
        }
      };

      ws.onerror = () => {
        ws.close();
      };
    }

    connectWs();
    return () => {
      closed = true;
      if (reconnectTimer) clearTimeout(reconnectTimer);
      if (wsRef.current) wsRef.current.close();
    };
  }, [activeTab]);

  async function handleStart() {
    setBusy(true);
    try {
      const st = await api.startSimulator();
      setSimulator(st);
    } catch (err) {
      setErrorBanner(err.message);
    } finally {
      setBusy(false);
    }
  }

  async function handleStop() {
    setBusy(true);
    try {
      const st = await api.stopSimulator();
      setSimulator(st);
    } catch (err) {
      setErrorBanner(err.message);
    } finally {
      setBusy(false);
    }
  }

  async function handleConfigChange(patch) {
    try {
      const st = await api.updateSimulatorConfig(patch);
      setSimulator(st);
    } catch (err) {
      setErrorBanner(err.message);
    }
  }

  async function handleInjectOnce(scenario) {
    setBusy(true);
    try {
      await api.generateOnce(scenario);
    } catch (err) {
      setErrorBanner(err.message);
    } finally {
      setBusy(false);
    }
  }

  async function handleStartSensor(cfg) {
    const st = await api.startSensor(cfg);
    setSensor(st);
    return st;
  }

  async function handleStopSensor() {
    const st = await api.stopSensor();
    setSensor(st);
    return st;
  }

  async function handleRefreshInterfaces() {
    const res = await api.getSensorInterfaces();
    setInterfaces(res.interfaces || []);
    if (res.status) setSensor(res.status);
  }

  async function handleUpdateInvestigation(alertId, payload) {
    const updated = await api.investigateAlert(alertId, payload);
    setAlerts((prev) => prev.map((a) => (a.alert_id === alertId ? updated : a)));
    setSelectedAlert(updated);
  }

  async function handleVerifyIntegrity(alertId) {
    const res = await api.verifyIntegrity(alertId);
    const [auditRes, dashRes, alertRes] = await Promise.all([
      api.listBlockchainAudit(),
      api.getDashboardSummary(),
      api.listAlerts({ limit: 100 }),
    ]);
    setAuditData(auditRes);
    setSummary(dashRes.summary);
    setAlerts(alertRes.items || []);
    return res;
  }

  async function handleTamperTest(alertId) {
    const res = await api.tamperTest(alertId, {});
    const [auditRes, alertRes] = await Promise.all([
      api.listBlockchainAudit(),
      api.listAlerts({ limit: 100 }),
    ]);
    setAuditData(auditRes);
    setAlerts(alertRes.items || []);
    return res;
  }

  function handleSelectAlert(alert) {
    setSelectedAlert(alert);
    setActiveTab("threats");
  }

  return (
    <div className="min-h-screen bg-[#070b14] text-slate-100 flex">
      {/* Sidebar */}
      <aside className="w-64 bg-[#0a101d] border-r border-slate-800/90 hidden md:flex flex-col shrink-0">
        <div className="p-5 border-b border-slate-800/90 flex items-center gap-3">
          <div className="p-2 rounded-xl bg-cyan-500/15 border border-cyan-500/35 text-cyan-400">
            <Shield className="w-6 h-6" />
          </div>
          <div>
            <h1 className="text-base font-bold tracking-tight text-slate-100">
              CyberShield AI
            </h1>
            <p className="text-[11px] text-slate-400">Explainable SOC & Ledger</p>
          </div>
        </div>

        <nav className="flex-1 p-3 space-y-1">
          {NAV_ITEMS.map((item) => {
            const Icon = item.icon;
            const active = activeTab === item.id;
            return (
              <button
                key={item.id}
                onClick={() => setActiveTab(item.id)}
                className={`w-full flex items-center gap-3 px-3.5 py-2.5 rounded-lg text-xs font-medium transition ${
                  active
                    ? "bg-cyan-500/15 text-cyan-300 border border-cyan-500/30"
                    : "text-slate-400 hover:bg-slate-800/50 hover:text-slate-200 border border-transparent"
                }`}
              >
                <Icon className="w-4 h-4 shrink-0" />
                <span>{item.label}</span>
              </button>
            );
          })}
        </nav>

        <div className="p-4 border-t border-slate-800/90 text-[11px] space-y-2 text-slate-400">
          <div className="flex items-center justify-between">
            <span>WebSocket Stream</span>
            <span
              className={`inline-flex items-center gap-1 font-mono ${
                wsConnected ? "text-emerald-400" : "text-rose-400"
              }`}
            >
              {wsConnected ? <Wifi className="w-3.5 h-3.5" /> : <WifiOff className="w-3.5 h-3.5" />}
              {wsConnected ? "LIVE" : "OFFLINE"}
            </span>
          </div>
          <div className="flex items-center justify-between">
            <span>Device 1 Sensor</span>
            <span className={`font-mono ${sensor?.is_running ? "text-emerald-400" : "text-slate-400"}`}>
              {sensor?.is_running ? "ACTIVE" : "IDLE"}
            </span>
          </div>
          <div className="flex items-center justify-between">
            <span>Hardhat Node</span>
            <span className={`font-mono ${blockchain?.connected ? "text-cyan-400" : "text-amber-400"}`}>
              {blockchain?.connected ? "ONLINE" : "CHECK"}
            </span>
          </div>
        </div>
      </aside>

      {/* Main Content */}
      <div className="flex-1 flex flex-col min-w-0">
        <header className="p-4 lg:p-6 pb-0 space-y-4">
          <div className="flex md:hidden items-center justify-between pb-2 border-b border-slate-800">
            <div className="flex items-center gap-2">
              <Shield className="w-5 h-5 text-cyan-400" />
              <span className="font-bold text-sm">CyberShield AI</span>
            </div>
            <select
              value={activeTab}
              onChange={(e) => setActiveTab(e.target.value)}
              className="bg-[#0d1424] border border-slate-700 rounded-md px-2.5 py-1 text-xs"
            >
              {NAV_ITEMS.map((item) => (
                <option key={item.id} value={item.id}>
                  {item.label}
                </option>
              ))}
            </select>
          </div>

          {errorBanner && (
            <div className="bg-rose-950/40 border border-rose-500/40 text-rose-200 rounded-lg px-4 py-2.5 text-xs flex justify-between items-center">
              <span>{errorBanner}</span>
              <button onClick={() => setErrorBanner(null)} className="underline">
                Dismiss
              </button>
            </div>
          )}

          <SimulatorControls
            simulator={simulator}
            onStart={handleStart}
            onStop={handleStop}
            onConfigChange={handleConfigChange}
            onInjectOnce={handleInjectOnce}
            busy={busy}
          />
        </header>

        <main className="flex-1 p-4 lg:p-6">
          {activeTab === "dashboard" && (
            <DashboardPage
              summary={summary}
              recentTraffic={traffic}
              recentAlerts={alerts}
              blockchain={blockchain}
              onSelectAlert={handleSelectAlert}
            />
          )}
          {activeTab === "sensor" && (
            <RealTimeSensorPage
              sensor={sensor}
              interfaces={interfaces}
              liveTraffic={traffic}
              liveAlerts={alerts}
              onStartSensor={handleStartSensor}
              onStopSensor={handleStopSensor}
              onRefreshInterfaces={handleRefreshInterfaces}
              onInspectAlert={handleSelectAlert}
            />
          )}
          {activeTab === "testing" && (
            <AttackTestingPage
              testRuns={testRuns}
              labLogs={labLogs}
              interfaces={interfaces}
              onRefresh={() => refreshTabSpecific("testing")}
            />
          )}
          {activeTab === "monitoring" && <LiveMonitoringPage traffic={traffic} />}
          {activeTab === "threats" && (
            <ThreatDetectionPage
              alerts={alerts}
              selectedAlert={selectedAlert}
              onSelectAlert={setSelectedAlert}
              onNavigateTab={setActiveTab}
              onUpdateInvestigation={handleUpdateInvestigation}
            />
          )}
          {activeTab === "explainable" && (
            <ExplainableAIPage
              alerts={alerts}
              selectedAlert={selectedAlert}
              onSelectAlert={setSelectedAlert}
            />
          )}
          {activeTab === "intelligence" && (
            <ThreatIntelligencePage correlations={correlations} />
          )}
          {activeTab === "blockchain" && (
            <BlockchainAuditPage
              auditData={auditData}
              onVerify={handleVerifyIntegrity}
              onTamperTest={handleTamperTest}
              onRefresh={() => refreshTabSpecific("blockchain")}
            />
          )}
          {activeTab === "analytics" && <AnalyticsReportsPage analytics={analytics} />}
        </main>
      </div>
    </div>
  );
}
