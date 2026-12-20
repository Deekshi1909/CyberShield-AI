import React from "react";
import { Crosshair, Terminal, ShieldAlert, CheckCircle2, Info } from "lucide-react";
import { CategoryBadge, formatTime } from "../components/Badges";

const SCENARIO_CARDS = [
  {
    name: "PORT SCAN",
    title: "Port Scanning",
    description:
      "Probes an explicit, limited port range on Device 1's LAN IP at a controlled rate to test multi-port flow detection.",
    evidence: "Packet Capture + Flow Aggregation (distinct dst ports in 15s)",
  },
  {
    name: "BRUTE FORCE",
    title: "Brute Force",
    description:
      "Sends controlled failed login attempts using dummy credentials to Device 1's isolated lab auth endpoint (/api/lab/auth/login).",
    evidence: "Application Auth Logs (confirmed failures >= 5 in 60s)",
  },
  {
    name: "SQL INJECTION",
    title: "SQL Injection",
    description:
      "Sends harmless SQLi test inputs to Device 1's isolated training catalog (/api/lab/vuln/products/search).",
    evidence: "HTTP Request & Application SQLi Security Logs",
  },
  {
    name: "DOS",
    title: "DoS-Like Traffic",
    description:
      "Executes a rate-limited, duration-capped HTTP load test against /api/lab/load-target without traffic exhaustion.",
    evidence: "Packet Capture + Flow Rate Aggregation",
  },
];

export default function AttackTestingPage({ testRuns, labLogs, interfaces, onRefresh }) {
  const lanIp =
    (interfaces || []).find((i) => !i.is_loopback && !i.ip.startsWith("169.254."))?.ip ||
    "127.0.0.1";

  return (
    <div className="space-y-5">
      <div className="bg-[#0d1424] border border-slate-800/90 rounded-xl p-5 space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-center gap-3">
            <div className="p-2 rounded-lg bg-amber-500/10 border border-amber-500/30 text-amber-400">
              <Crosshair className="w-5 h-5" />
            </div>
            <div>
              <h2 className="text-sm font-semibold text-slate-100">
                Two-Device Authorized Attack Testing Panel
              </h2>
              <p className="text-xs text-slate-400">
                Test execution status reported by Device 2 is kept strictly separate from genuine
                observed sensor & application-log detections
              </p>
            </div>
          </div>

          <button
            onClick={onRefresh}
            className="px-3 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 border border-slate-700 text-xs text-slate-200"
          >
            Refresh Test Runs
          </button>
        </div>

        <div className="bg-[#111a2e] border border-slate-800 rounded-lg p-3 text-xs text-slate-300 flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-center gap-2">
            <Terminal className="w-4 h-4 text-cyan-400 shrink-0" />
            <span>
              Run on <strong>Device 2</strong>:
              <code className="ml-2 px-2 py-0.5 rounded bg-black/40 font-mono text-cyan-300">
                python device2_attacker/device2_app.py --host 127.0.0.1 --port 8090
              </code>
            </span>
          </div>
          <span className="font-mono text-emerald-300">
            Device 1 Target IP: {lanIp}:8000
          </span>
        </div>

        {/* 4 Scenario Overview Cards */}
        <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-4 gap-3 pt-1">
          {SCENARIO_CARDS.map((sc) => {
            const latest = (testRuns || []).find((r) => r.scenario === sc.name);
            return (
              <div
                key={sc.name}
                className="bg-[#111a2e] border border-slate-800 rounded-lg p-3.5 space-y-2"
              >
                <div className="flex items-center justify-between">
                  <CategoryBadge category={sc.name} />
                  <span
                    className={`text-[10px] font-mono px-2 py-0.5 rounded border ${
                      latest?.status === "COMPLETED"
                        ? "bg-emerald-500/15 text-emerald-300 border-emerald-500/40"
                        : latest?.status === "RUNNING"
                        ? "bg-cyan-500/15 text-cyan-300 border-cyan-500/40 animate-pulse"
                        : "bg-slate-800 text-slate-400 border-slate-700"
                    }`}
                  >
                    {latest?.status || "NOT RUN"}
                  </span>
                </div>
                <h3 className="text-xs font-semibold text-slate-100">{sc.title}</h3>
                <p className="text-[11px] text-slate-400 leading-relaxed">{sc.description}</p>
                <p className="text-[10px] font-mono text-cyan-300/90 pt-1 border-t border-slate-800">
                  Evidence: {sc.evidence}
                </p>
              </div>
            );
          })}
        </div>
      </div>

      {/* Reported Device 2 Test Executions */}
      <div className="bg-[#0d1424] border border-slate-800/90 rounded-xl overflow-hidden">
        <div className="px-5 py-4 border-b border-slate-800 flex items-center justify-between">
          <div>
            <h3 className="text-sm font-semibold text-slate-100">
              Device 2 Test Execution History (Control Plane)
            </h3>
            <p className="text-xs text-slate-400">
              Shows what Device 2 ran; verify actual detection in Real-Time Sensor & Threat Detection
            </p>
          </div>
          <span className="inline-flex items-center gap-1 text-[11px] text-slate-400">
            <Info className="w-3.5 h-3.5 text-cyan-400" />
            Separated from sensor observations
          </span>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="bg-[#111a2e] text-slate-400 uppercase tracking-wider">
              <tr>
                <th className="px-4 py-3">Test ID</th>
                <th className="px-4 py-3">Scenario</th>
                <th className="px-4 py-3">Source Device</th>
                <th className="px-4 py-3">Target</th>
                <th className="px-4 py-3">Status</th>
                <th className="px-4 py-3">Started</th>
                <th className="px-4 py-3">Result Summary</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/70">
              {(testRuns || []).length === 0 ? (
                <tr>
                  <td colSpan={7} className="px-4 py-8 text-center text-slate-500">
                    No Device 2 test runs recorded yet.
                  </td>
                </tr>
              ) : (
                testRuns.map((run) => (
                  <tr key={run.test_id} className="hover:bg-slate-800/40">
                    <td className="px-4 py-3 font-mono text-cyan-300">{run.test_id}</td>
                    <td className="px-4 py-3">
                      <CategoryBadge category={run.scenario} />
                    </td>
                    <td className="px-4 py-3 text-slate-300">{run.source_device}</td>
                    <td className="px-4 py-3 font-mono text-slate-300">
                      {run.target_ip}:{run.target_port}
                    </td>
                    <td className="px-4 py-3 font-mono">{run.status}</td>
                    <td className="px-4 py-3 font-mono text-slate-400">
                      {formatTime(run.started_at)}
                    </td>
                    <td className="px-4 py-3 text-slate-300">{run.summary || "In progress..."}</td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </div>

      {/* Application Target Security Logs (Auth + SQLi) */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-5">
        <div className="bg-[#0d1424] border border-slate-800/90 rounded-xl p-4 space-y-3">
          <div className="flex items-center gap-2 text-xs font-semibold text-slate-100">
            <ShieldAlert className="w-4 h-4 text-amber-400" />
            Device 1 Lab Auth Target Logs (Brute Force Evidence)
          </div>
          <div className="space-y-2 max-h-56 overflow-y-auto text-xs">
            {(labLogs?.auth_logs || []).length === 0 ? (
              <p className="text-slate-500 text-xs">No lab auth attempts logged yet.</p>
            ) : (
              labLogs.auth_logs.slice(0, 15).map((l) => (
                <div
                  key={l.event_id}
                  className="bg-[#111a2e] border border-slate-800 rounded p-2.5 flex justify-between items-center"
                >
                  <div>
                    <span className="font-mono text-slate-200">{l.src_ip}</span>{" "}
                    <span className="text-slate-400">user={l.username}</span>
                    <span className="ml-2 text-rose-300 font-mono">
                      fails(60s): {l.recent_failures_60s}
                    </span>
                  </div>
                  <span className="font-mono text-[11px] text-slate-400">
                    {l.success ? "SUCCESS" : "FAILED"} &bull; {formatTime(l.timestamp)}
                  </span>
                </div>
              ))
            )}
          </div>
        </div>

        <div className="bg-[#0d1424] border border-slate-800/90 rounded-xl p-4 space-y-3">
          <div className="flex items-center gap-2 text-xs font-semibold text-slate-100">
            <CheckCircle2 className="w-4 h-4 text-purple-400" />
            Device 1 Vulnerable Training App Logs (SQLi Evidence)
          </div>
          <div className="space-y-2 max-h-56 overflow-y-auto text-xs">
            {(labLogs?.sqli_logs || []).length === 0 ? (
              <p className="text-slate-500 text-xs">No training web app queries logged yet.</p>
            ) : (
              labLogs.sqli_logs.slice(0, 15).map((l) => (
                <div
                  key={l.event_id}
                  className="bg-[#111a2e] border border-slate-800 rounded p-2.5 space-y-1"
                >
                  <div className="flex justify-between">
                    <span className="font-mono text-slate-200">{l.src_ip}</span>
                    <span className="font-mono text-[11px] text-slate-400">
                      {formatTime(l.timestamp)}
                    </span>
                  </div>
                  <p className="font-mono text-[11px] text-cyan-300 break-all">q="{l.query}"</p>
                  {(l.matched_rules || []).length > 0 && (
                    <p className="text-[11px] text-rose-300">
                      Matched: {l.matched_rules.join(", ")}
                    </p>
                  )}
                </div>
              ))
            )}
          </div>
        </div>
      </div>
    </div>
  );
}
