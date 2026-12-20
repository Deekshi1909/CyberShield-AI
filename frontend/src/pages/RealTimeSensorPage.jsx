import React, { useEffect, useState } from "react";
import { Play, Square, Network, AlertTriangle, RefreshCw, ShieldCheck } from "lucide-react";
import {
  CategoryBadge,
  EvidenceBadge,
  IntegrityBadge,
  RiskBadge,
  formatTime,
} from "../components/Badges";

export default function RealTimeSensorPage({
  sensor,
  interfaces,
  liveTraffic,
  liveAlerts,
  onStartSensor,
  onStopSensor,
  onRefreshInterfaces,
  onInspectAlert,
}) {
  const [selectedIface, setSelectedIface] = useState("");
  const [captureFilter, setCaptureFilter] = useState("");
  const [busy, setBusy] = useState(false);
  const [sensorErr, setSensorErr] = useState(null);

  useEffect(() => {
    if (!selectedIface && interfaces && interfaces.length > 0) {
      setSelectedIface(interfaces[0].id);
    }
  }, [interfaces, selectedIface]);

  const caps = sensor?.capabilities || {};
  const isRunning = sensor?.is_running;

  async function handleStart() {
    setBusy(true);
    setSensorErr(null);
    try {
      await onStartSensor({
        interface_id: selectedIface || null,
        capture_filter: captureFilter.trim() || null,
      });
    } catch (err) {
      setSensorErr(err.message);
    } finally {
      setBusy(false);
    }
  }

  async function handleStop() {
    setBusy(true);
    setSensorErr(null);
    try {
      await onStopSensor();
    } catch (err) {
      setSensorErr(err.message);
    } finally {
      setBusy(false);
    }
  }

  // Filter strictly non-simulated live network traffic & live alerts
  const observedFlows = liveTraffic.filter((t) => !t.is_simulated);
  const observedAlerts = liveAlerts.filter((a) => a.evidence_source !== "SIMULATION");

  return (
    <div className="space-y-5">
      {/* Sensor Control Card */}
      <div className="bg-[#0d1424] border border-slate-800/90 rounded-xl p-5 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-4">
          <div className="flex items-center gap-3">
            <div className="p-2.5 rounded-lg bg-emerald-500/10 border border-emerald-500/30 text-emerald-400">
              <Network className="w-5 h-5" />
            </div>
            <div>
              <h2 className="text-sm font-semibold text-slate-100">
                Device 1 Real-Time Network Intrusion Sensor
              </h2>
              <p className="text-xs text-slate-400">
                Captures incoming LAN packets directed to Device 1, aggregates bidirectional flows,
                and feeds the ML + SHAP + Blockchain pipeline
              </p>
            </div>
          </div>

          <div className="flex items-center gap-2">
            <span
              className={`px-2.5 py-1 rounded text-xs font-mono font-semibold border ${
                isRunning
                  ? "bg-emerald-500/15 text-emerald-300 border-emerald-500/40"
                  : "bg-slate-800 text-slate-400 border-slate-700"
              }`}
            >
              {isRunning ? `CAPTURING (${sensor.capture_backend})` : "SENSOR STOPPED"}
            </span>
            <button
              onClick={onRefreshInterfaces}
              className="p-2 rounded-lg bg-slate-800 hover:bg-slate-700 border border-slate-700 text-slate-300"
              title="Refresh network interfaces"
            >
              <RefreshCw className="w-3.5 h-3.5" />
            </button>
          </div>
        </div>

        {/* Driver / Permission Warning if not ready */}
        {!caps.live_capture_ready && (
          <div className="bg-amber-950/30 border border-amber-500/40 rounded-lg p-3 text-xs text-amber-200 flex items-start gap-2.5">
            <AlertTriangle className="w-4 h-4 text-amber-400 shrink-0 mt-0.5" />
            <div>
              <p className="font-semibold">Packet Capture Driver / Privilege Notice</p>
              <p className="text-amber-200/80 mt-0.5">
                {caps.message} (Scapy: {caps.scapy_available ? "Yes" : "No"}, Npcap:{" "}
                {caps.npcap_installed ? "Installed" : "Not Found"}, Admin:{" "}
                {caps.is_admin ? "Yes" : "No"})
              </p>
            </div>
          </div>
        )}

        {(sensorErr || sensor?.last_error) && (
          <div className="bg-rose-950/30 border border-rose-500/40 rounded-lg p-3 text-xs text-rose-200">
            {sensorErr || sensor?.last_error}
          </div>
        )}

        {/* Controls */}
        <div className="grid grid-cols-1 md:grid-cols-3 gap-3 text-xs">
          <div>
            <label className="block text-slate-400 mb-1">Network Interface (Device 1)</label>
            <select
              value={selectedIface}
              disabled={isRunning}
              onChange={(e) => setSelectedIface(e.target.value)}
              className="w-full bg-[#111a2e] border border-slate-700 rounded-lg px-3 py-2 text-slate-200 disabled:opacity-60"
            >
              {(interfaces || []).map((iface) => (
                <option key={iface.id} value={iface.id}>
                  {iface.name} — {iface.ip} {iface.is_loopback ? "(Loopback)" : "(LAN)"}
                </option>
              ))}
            </select>
          </div>

          <div>
            <label className="block text-slate-400 mb-1">Capture Filter (BPF / Optional)</label>
            <input
              type="text"
              disabled={isRunning}
              value={captureFilter}
              onChange={(e) => setCaptureFilter(e.target.value)}
              placeholder="Auto: ip host <Device-1-IP> and (tcp or udp)"
              className="w-full bg-[#111a2e] border border-slate-700 rounded-lg px-3 py-2 text-slate-200 font-mono disabled:opacity-60"
            />
          </div>

          <div className="flex items-end gap-2">
            {!isRunning ? (
              <button
                onClick={handleStart}
                disabled={busy}
                className="flex-1 inline-flex items-center justify-center gap-1.5 px-4 py-2 rounded-lg bg-emerald-600 hover:bg-emerald-500 text-white font-semibold transition disabled:opacity-50"
              >
                <Play className="w-4 h-4" />
                Start Sensor Capture
              </button>
            ) : (
              <button
                onClick={handleStop}
                disabled={busy}
                className="flex-1 inline-flex items-center justify-center gap-1.5 px-4 py-2 rounded-lg bg-rose-600 hover:bg-rose-500 text-white font-semibold transition disabled:opacity-50"
              >
                <Square className="w-4 h-4" />
                Stop Sensor Capture
              </button>
            )}
          </div>
        </div>

        {/* Live Telemetry Counters */}
        <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-6 gap-3 pt-2 text-xs">
          <div className="bg-[#111a2e] border border-slate-800 rounded-lg p-3">
            <span className="text-slate-400">Selected Interface</span>
            <p className="font-mono text-slate-100 mt-1 truncate">
              {sensor?.selected_interface || "—"}
            </p>
          </div>
          <div className="bg-[#111a2e] border border-slate-800 rounded-lg p-3">
            <span className="text-slate-400">Target Device IP</span>
            <p className="font-mono text-cyan-300 mt-1">{sensor?.target_ip || "—"}</p>
          </div>
          <div className="bg-[#111a2e] border border-slate-800 rounded-lg p-3">
            <span className="text-slate-400">Packets Captured</span>
            <p className="font-mono text-lg font-bold text-slate-100 mt-0.5">
              {sensor?.packets_matched ?? 0}
            </p>
          </div>
          <div className="bg-[#111a2e] border border-slate-800 rounded-lg p-3">
            <span className="text-slate-400">Flows Generated</span>
            <p className="font-mono text-lg font-bold text-cyan-300 mt-0.5">
              {sensor?.flows_generated ?? 0}
            </p>
          </div>
          <div className="bg-[#111a2e] border border-slate-800 rounded-lg p-3">
            <span className="text-slate-400">Incoming Rate</span>
            <p className="font-mono text-lg font-bold text-emerald-300 mt-0.5">
              {sensor?.incoming_packet_rate ?? 0} pkt/s
            </p>
          </div>
          <div className="bg-[#111a2e] border border-slate-800 rounded-lg p-3">
            <span className="text-slate-400">Duplicates Dropped</span>
            <p className="font-mono text-lg font-bold text-slate-300 mt-0.5">
              {sensor?.duplicates_dropped ?? 0}
            </p>
          </div>
        </div>
      </div>

      {/* Live Network Alerts Table (Non-Simulated) */}
      <div className="bg-[#0d1424] border border-slate-800/90 rounded-xl overflow-hidden">
        <div className="px-5 py-4 border-b border-slate-800 flex items-center justify-between">
          <div>
            <h3 className="text-sm font-semibold text-slate-100">
              Genuine Observed Network & Application Alerts
            </h3>
            <p className="text-xs text-slate-400">
              Strictly separated from synthetic simulator alerts; click a row to inspect SHAP &
              evidence details
            </p>
          </div>
          <span className="text-xs font-mono text-emerald-400">
            {observedAlerts.length} live alert(s)
          </span>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="bg-[#111a2e] text-slate-400 uppercase tracking-wider">
              <tr>
                <th className="px-4 py-3">Time</th>
                <th className="px-4 py-3">Evidence</th>
                <th className="px-4 py-3">Source &rarr; Target</th>
                <th className="px-4 py-3">Protocol</th>
                <th className="px-4 py-3">Attack Category</th>
                <th className="px-4 py-3">Confidence</th>
                <th className="px-4 py-3">Risk</th>
                <th className="px-4 py-3">SHAP Summary</th>
                <th className="px-4 py-3">Blockchain</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/70">
              {observedAlerts.length === 0 ? (
                <tr>
                  <td colSpan={9} className="px-4 py-8 text-center text-slate-500">
                    No genuine Device 2 network or lab-app alerts observed yet.
                  </td>
                </tr>
              ) : (
                observedAlerts.map((a) => (
                  <tr
                    key={a.alert_id}
                    onClick={() => onInspectAlert(a)}
                    className="hover:bg-slate-800/40 cursor-pointer transition"
                  >
                    <td className="px-4 py-3 font-mono text-slate-400">{formatTime(a.timestamp)}</td>
                    <td className="px-4 py-3">
                      <EvidenceBadge source={a.evidence_source} />
                    </td>
                    <td className="px-4 py-3 font-mono text-slate-200">
                      {a.src_ip}:{a.src_port} &rarr; {a.dst_ip}:{a.dst_port}
                    </td>
                    <td className="px-4 py-3 font-mono text-cyan-300">{a.protocol}</td>
                    <td className="px-4 py-3">
                      <CategoryBadge category={a.attack_category} />
                    </td>
                    <td className="px-4 py-3 font-mono text-slate-200">
                      {(a.confidence_score * 100).toFixed(1)}%
                    </td>
                    <td className="px-4 py-3">
                      <div className="flex items-center gap-1.5">
                        <RiskBadge level={a.risk_level} />
                        <span className="font-mono text-slate-300">{a.risk_score}</span>
                      </div>
                    </td>
                    <td className="px-4 py-3 max-w-xs truncate text-slate-300" title={a.explanation?.summary}>
                      {a.explanation?.top_features?.[0]
                        ? `${a.explanation.top_features[0].display_name} (${a.explanation.top_features[0].shap_value >= 0 ? "+" : ""}${a.explanation.top_features[0].shap_value})`
                        : a.explanation?.summary || "—"}
                    </td>
                    <td className="px-4 py-3">
                      <IntegrityBadge status={a.last_integrity_status} />
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </div>

      {/* Live Observed Flows Table */}
      <div className="bg-[#0d1424] border border-slate-800/90 rounded-xl overflow-hidden">
        <div className="px-5 py-4 border-b border-slate-800 flex items-center justify-between">
          <div className="flex items-center gap-2">
            <ShieldCheck className="w-4 h-4 text-cyan-400" />
            <h3 className="text-sm font-semibold text-slate-100">
              Observed Packet & Flow Telemetry (Device 2 &rarr; Device 1)
            </h3>
          </div>
          <span className="text-xs font-mono text-slate-400">{observedFlows.length} flow(s)</span>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="bg-[#111a2e] text-slate-400 uppercase tracking-wider">
              <tr>
                <th className="px-4 py-3">Time</th>
                <th className="px-4 py-3">Evidence</th>
                <th className="px-4 py-3">Source IP:Port</th>
                <th className="px-4 py-3">Dest IP:Port</th>
                <th className="px-4 py-3">Protocol</th>
                <th className="px-4 py-3">Packets / Bytes</th>
                <th className="px-4 py-3">Classification</th>
                <th className="px-4 py-3">ML Confidence</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/70">
              {observedFlows.length === 0 ? (
                <tr>
                  <td colSpan={8} className="px-4 py-8 text-center text-slate-500">
                    Waiting for incoming packets on Device 1 sensor.
                  </td>
                </tr>
              ) : (
                [...observedFlows].reverse().map((f) => (
                  <tr key={f.record_id} className="hover:bg-slate-800/40 transition">
                    <td className="px-4 py-2.5 font-mono text-slate-400">{formatTime(f.timestamp)}</td>
                    <td className="px-4 py-2.5">
                      <EvidenceBadge source={f.evidence_source} />
                    </td>
                    <td className="px-4 py-2.5 font-mono text-slate-200">
                      {f.src_ip}:{f.src_port}
                    </td>
                    <td className="px-4 py-2.5 font-mono text-slate-200">
                      {f.dst_ip}:{f.dst_port}
                    </td>
                    <td className="px-4 py-2.5 font-mono text-cyan-300">{f.protocol}</td>
                    <td className="px-4 py-2.5 font-mono text-slate-300">
                      {f.packet_count} pkts / {f.bytes_transferred} B
                    </td>
                    <td className="px-4 py-2.5">
                      <CategoryBadge category={f.predicted_category} />
                    </td>
                    <td className="px-4 py-2.5 font-mono text-slate-200">
                      {(f.confidence_score * 100).toFixed(1)}%
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}
