import React from "react";
import { Play, Square, Zap, Sliders } from "lucide-react";

const SCENARIOS = [
  { value: "AUTO", label: "Auto Mix" },
  { value: "BENIGN", label: "Normal Traffic" },
  { value: "PORT SCAN", label: "Port Scan" },
  { value: "BRUTE FORCE", label: "Brute Force" },
  { value: "SQL INJECTION", label: "SQL Injection" },
  { value: "DOS", label: "DoS Flood" },
];

export default function SimulatorControls({
  simulator,
  onStart,
  onStop,
  onConfigChange,
  onInjectOnce,
  busy,
}) {
  const isRunning = simulator?.is_running;
  const interval = simulator?.interval_seconds ?? 3.0;
  const attackProb = Math.round((simulator?.attack_probability ?? 0.35) * 100);
  const manualScenario = simulator?.manual_scenario || "AUTO";

  return (
    <div className="bg-[#0d1424] border border-slate-800/90 rounded-xl p-4 flex flex-wrap items-center justify-between gap-4">
      <div className="flex items-center gap-3">
        <div className="flex items-center gap-2">
          <span
            className={`h-2.5 w-2.5 rounded-full ${
              isRunning ? "bg-emerald-400 animate-pulse" : "bg-slate-500"
            }`}
          />
          <span className="text-xs font-semibold uppercase tracking-wider text-slate-300">
            Traffic Simulator
          </span>
          <span className="text-[11px] px-2 py-0.5 rounded bg-cyan-500/10 text-cyan-300 border border-cyan-500/30">
            SYNTHETIC / SAFE LOCAL
          </span>
        </div>

        <div className="flex items-center gap-2 ml-2">
          {!isRunning ? (
            <button
              onClick={onStart}
              disabled={busy}
              className="inline-flex items-center gap-1.5 px-3.5 py-1.5 rounded-lg bg-cyan-600 hover:bg-cyan-500 text-white text-xs font-semibold transition disabled:opacity-50"
            >
              <Play className="w-3.5 h-3.5" />
              Start Simulation
            </button>
          ) : (
            <button
              onClick={onStop}
              disabled={busy}
              className="inline-flex items-center gap-1.5 px-3.5 py-1.5 rounded-lg bg-rose-600 hover:bg-rose-500 text-white text-xs font-semibold transition disabled:opacity-50"
            >
              <Square className="w-3.5 h-3.5" />
              Stop Simulation
            </button>
          )}
          <button
            onClick={() => onInjectOnce(manualScenario === "AUTO" ? null : manualScenario)}
            disabled={busy}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 text-slate-200 border border-slate-700 text-xs font-medium transition disabled:opacity-50"
            title="Generate one immediate flow record through the full ML + Blockchain pipeline"
          >
            <Zap className="w-3.5 h-3.5 text-cyan-400" />
            Inject Flow
          </button>
        </div>
      </div>

      <div className="flex flex-wrap items-center gap-5 text-xs text-slate-300">
        <div className="flex items-center gap-2">
          <Sliders className="w-3.5 h-3.5 text-slate-400" />
          <label className="text-slate-400">Interval:</label>
          <input
            type="range"
            min="1"
            max="8"
            step="0.5"
            value={interval}
            onChange={(e) => onConfigChange({ interval_seconds: parseFloat(e.target.value) })}
            className="w-24 accent-cyan-400 cursor-pointer"
          />
          <span className="font-mono text-cyan-300 w-9">{interval}s</span>
        </div>

        <div className="flex items-center gap-2">
          <label className="text-slate-400">Attack Ratio:</label>
          <input
            type="range"
            min="0"
            max="100"
            step="5"
            value={attackProb}
            onChange={(e) =>
              onConfigChange({ attack_probability: parseInt(e.target.value, 10) / 100 })
            }
            className="w-24 accent-blue-400 cursor-pointer"
          />
          <span className="font-mono text-blue-300 w-10">{attackProb}%</span>
        </div>

        <div className="flex items-center gap-2">
          <label className="text-slate-400">Scenario:</label>
          <select
            value={manualScenario}
            onChange={(e) => onConfigChange({ manual_scenario: e.target.value })}
            className="bg-[#111a2e] border border-slate-700 rounded-md px-2.5 py-1 text-xs text-slate-200 focus:outline-none focus:border-cyan-500"
          >
            {SCENARIOS.map((s) => (
              <option key={s.value} value={s.value}>
                {s.label}
              </option>
            ))}
          </select>
        </div>
      </div>
    </div>
  );
}
