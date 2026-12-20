import React, { useState } from "react";
import { BrainCircuit, Shield, CheckSquare } from "lucide-react";
import { CategoryBadge, EvidenceBadge, IntegrityBadge, RiskBadge, formatTime } from "../components/Badges";

export default function ThreatDetectionPage({
  alerts,
  selectedAlert,
  onSelectAlert,
  onNavigateTab,
  onUpdateInvestigation,
}) {
  const [catFilter, setCatFilter] = useState("ALL");
  const [riskFilter, setRiskFilter] = useState("ALL");
  const [statusInput, setStatusInput] = useState("INVESTIGATING");
  const [notesInput, setNotesInput] = useState("");
  const [saving, setSaving] = useState(false);

  const filtered = alerts.filter((a) => {
    if (catFilter !== "ALL" && a.attack_category !== catFilter) return false;
    if (riskFilter !== "ALL" && a.risk_level !== riskFilter) return false;
    return true;
  });

  const active = selectedAlert || filtered[0] || null;

  async function handleSaveInvestigation(e) {
    e.preventDefault();
    if (!active || !notesInput.trim()) return;
    setSaving(true);
    try {
      await onUpdateInvestigation(active.alert_id, {
        analyst_name: "SOC-Analyst-01",
        status: statusInput,
        notes: notesInput.trim(),
      });
      setNotesInput("");
    } finally {
      setSaving(false);
    }
  }

  return (
    <div className="grid grid-cols-1 xl:grid-cols-3 gap-5">
      {/* Left: Alert Queue */}
      <div className="xl:col-span-2 bg-[#0d1424] border border-slate-800/90 rounded-xl overflow-hidden flex flex-col">
        <div className="px-5 py-4 border-b border-slate-800 flex flex-wrap items-center justify-between gap-3">
          <div>
            <h2 className="text-sm font-semibold text-slate-100">Detected Security Threats</h2>
            <p className="text-xs text-slate-400">
              Prioritized by composite risk score (severity, asset criticality, correlation, confidence)
            </p>
          </div>
          <div className="flex items-center gap-2 text-xs">
            <select
              value={catFilter}
              onChange={(e) => setCatFilter(e.target.value)}
              className="bg-[#111a2e] border border-slate-700 rounded-md px-2.5 py-1.5 text-slate-200"
            >
              <option value="ALL">All Categories</option>
              <option value="PORT SCAN">PORT SCAN</option>
              <option value="BRUTE FORCE">BRUTE FORCE</option>
              <option value="SQL INJECTION">SQL INJECTION</option>
              <option value="DOS">DOS</option>
            </select>
            <select
              value={riskFilter}
              onChange={(e) => setRiskFilter(e.target.value)}
              className="bg-[#111a2e] border border-slate-700 rounded-md px-2.5 py-1.5 text-slate-200"
            >
              <option value="ALL">All Risk Levels</option>
              <option value="CRITICAL">CRITICAL</option>
              <option value="HIGH">HIGH</option>
              <option value="MEDIUM">MEDIUM</option>
              <option value="LOW">LOW</option>
            </select>
          </div>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="bg-[#111a2e] text-slate-400 uppercase tracking-wider">
              <tr>
                <th className="px-4 py-3">Attack Type</th>
                <th className="px-4 py-3">Source IP</th>
                <th className="px-4 py-3">Destination</th>
                <th className="px-4 py-3">Confidence</th>
                <th className="px-4 py-3">Risk Score</th>
                <th className="px-4 py-3">Severity</th>
                <th className="px-4 py-3">Timestamp</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/70">
              {filtered.length === 0 ? (
                <tr>
                  <td colSpan={7} className="px-4 py-10 text-center text-slate-500">
                    No matching alerts found.
                  </td>
                </tr>
              ) : (
                filtered.map((a) => {
                  const isSel = active?.alert_id === a.alert_id;
                  return (
                    <tr
                      key={a.alert_id}
                      onClick={() => onSelectAlert(a)}
                      className={`cursor-pointer transition ${
                        isSel ? "bg-cyan-500/10" : "hover:bg-slate-800/40"
                      }`}
                    >
                      <td className="px-4 py-3">
                        <CategoryBadge category={a.attack_category} />
                      </td>
                      <td className="px-4 py-3 font-mono text-slate-200">{a.src_ip}</td>
                      <td className="px-4 py-3 font-mono text-slate-300">
                        {a.dst_ip}:{a.dst_port}
                      </td>
                      <td className="px-4 py-3 font-mono text-slate-200">
                        {(a.confidence_score * 100).toFixed(1)}%
                      </td>
                      <td className="px-4 py-3 font-mono font-semibold text-cyan-300">
                        {a.risk_score} / 100
                      </td>
                      <td className="px-4 py-3">
                        <RiskBadge level={a.risk_level} />
                      </td>
                      <td className="px-4 py-3 font-mono text-slate-400">
                        {formatTime(a.timestamp)}
                      </td>
                    </tr>
                  );
                })
              )}
            </tbody>
          </table>
        </div>
      </div>

      {/* Right: Alert Detail Inspector */}
      <div className="bg-[#0d1424] border border-slate-800/90 rounded-xl p-5 space-y-5">
        {!active ? (
          <div className="h-64 flex items-center justify-center text-xs text-slate-500">
            Select an alert to inspect details
          </div>
        ) : (
          <>
            <div className="flex items-start justify-between gap-2">
              <div>
                <p className="text-xs font-mono text-cyan-400">{active.alert_id}</p>
                <h3 className="text-base font-semibold text-slate-100 mt-0.5">
                  {active.attack_category}
                </h3>
                <p className="text-xs text-slate-400 mt-1">{active.description}</p>
              </div>
              <RiskBadge level={active.risk_level} />
            </div>

            <div className="grid grid-cols-2 gap-3 text-xs">
              <div className="bg-[#111a2e] border border-slate-800 rounded-lg p-3">
                <span className="text-slate-400">Model Confidence</span>
                <p className="text-lg font-mono font-semibold text-blue-300 mt-0.5">
                  {(active.confidence_score * 100).toFixed(1)}%
                </p>
              </div>
              <div className="bg-[#111a2e] border border-slate-800 rounded-lg p-3">
                <span className="text-slate-400">Composite Risk Score</span>
                <p className="text-lg font-mono font-semibold text-cyan-300 mt-0.5">
                  {active.risk_score} / 100
                </p>
              </div>
            </div>

            <div className="bg-[#111a2e] border border-slate-800 rounded-lg p-3 space-y-1.5 text-xs">
              <div className="flex justify-between items-center">
                <span className="text-slate-400">Evidence Source:</span>
                <EvidenceBadge source={active.evidence_source || "SIMULATION"} />
              </div>
              <div className="flex justify-between">
                <span className="text-slate-400">Target Asset:</span>
                <span className="text-slate-200 font-medium">
                  {active.dst_asset_name} ({active.dst_asset_criticality})
                </span>
              </div>
              <div className="flex justify-between">
                <span className="text-slate-400">Investigation Status:</span>
                <span className="font-mono text-cyan-300">{active.investigation_status}</span>
              </div>
              <div className="flex justify-between items-center">
                <span className="text-slate-400">Blockchain Integrity:</span>
                <IntegrityBadge status={active.last_integrity_status} />
              </div>
              {active.evidence_details?.ml_model_output?.note && (
                <p className="text-[11px] text-slate-400 pt-1 border-t border-slate-800">
                  {active.evidence_details.ml_model_output.note}
                </p>
              )}
              {active.evidence_details?.limitation_note && (
                <p className="text-[11px] text-indigo-300 pt-1 border-t border-slate-800">
                  {active.evidence_details.limitation_note}
                </p>
              )}
            </div>

            <div className="flex gap-2">
              <button
                onClick={() => onNavigateTab("explainable")}
                className="flex-1 inline-flex items-center justify-center gap-1.5 px-3 py-2 rounded-lg bg-cyan-600/20 hover:bg-cyan-600/30 border border-cyan-500/40 text-cyan-300 text-xs font-semibold transition"
              >
                <BrainCircuit className="w-4 h-4" />
                View SHAP
              </button>
              <button
                onClick={() => onNavigateTab("blockchain")}
                className="flex-1 inline-flex items-center justify-center gap-1.5 px-3 py-2 rounded-lg bg-blue-600/20 hover:bg-blue-600/30 border border-blue-500/40 text-blue-300 text-xs font-semibold transition"
              >
                <Shield className="w-4 h-4" />
                Audit Ledger
              </button>
            </div>

            {/* Analyst Investigation Update */}
            <form onSubmit={handleSaveInvestigation} className="space-y-2.5 pt-2 border-t border-slate-800">
              <div className="flex items-center gap-1.5 text-xs font-semibold text-slate-200">
                <CheckSquare className="w-3.5 h-3.5 text-cyan-400" />
                Analyst Investigation Action
              </div>
              <select
                value={statusInput}
                onChange={(e) => setStatusInput(e.target.value)}
                className="w-full bg-[#111a2e] border border-slate-700 rounded-md px-2.5 py-1.5 text-xs text-slate-200"
              >
                <option value="INVESTIGATING">INVESTIGATING</option>
                <option value="CONTAINED">CONTAINED</option>
                <option value="RESOLVED">RESOLVED</option>
                <option value="FALSE_POSITIVE">FALSE_POSITIVE</option>
              </select>
              <textarea
                rows={2}
                placeholder="Record analyst triage notes..."
                value={notesInput}
                onChange={(e) => setNotesInput(e.target.value)}
                className="w-full bg-[#111a2e] border border-slate-700 rounded-md px-2.5 py-1.5 text-xs text-slate-200 focus:outline-none focus:border-cyan-500"
              />
              <button
                type="submit"
                disabled={saving || !notesInput.trim()}
                className="w-full py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 text-slate-100 text-xs font-semibold border border-slate-700 transition disabled:opacity-50"
              >
                {saving ? "Saving..." : "Log Investigation Note"}
              </button>
            </form>

            {active.investigations?.length > 0 && (
              <div className="space-y-2 max-h-40 overflow-y-auto pt-2 border-t border-slate-800">
                <p className="text-[11px] font-semibold uppercase text-slate-400">
                  Investigation History
                </p>
                {active.investigations.map((inv) => (
                  <div key={inv.id} className="text-[11px] bg-[#111a2e] rounded p-2 border border-slate-800">
                    <div className="flex justify-between text-slate-400">
                      <span className="font-semibold text-slate-300">{inv.analyst_name}</span>
                      <span className="font-mono">{formatTime(inv.created_at)}</span>
                    </div>
                    <p className="text-slate-300 mt-1">{inv.notes}</p>
                  </div>
                ))}
              </div>
            )}
          </>
        )}
      </div>
    </div>
  );
}
