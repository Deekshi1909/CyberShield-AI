import React from "react";
import { Download, BarChart3 } from "lucide-react";
import {
  ResponsiveContainer,
  BarChart,
  Bar,
  XAxis,
  YAxis,
  CartesianGrid,
  Tooltip,
  Legend,
  LineChart,
  Line,
} from "recharts";
import { api } from "../services/api";

export default function AnalyticsReportsPage({ analytics }) {
  const summary = analytics?.summary || {};
  const trends = analytics?.daily_trends || [];
  const evalMeta = analytics?.model_evaluation || {};
  const rf = evalMeta?.models?.random_forest || {};
  const xgb = evalMeta?.models?.xgboost || {};
  const labels = evalMeta?.class_labels || [];
  const cm = rf?.confusion_matrix || [];

  const categoryData = Object.entries(summary?.attacks_by_category || {}).map(
    ([category, count]) => ({ category, count })
  );

  const bcStats = summary?.blockchain_stats || { verified: 0, tampered: 0, pending_or_error: 0 };

  return (
    <div className="space-y-6">
      {/* Header & CSV Export */}
      <div className="bg-[#0d1424] border border-slate-800/90 rounded-xl p-4 flex flex-wrap items-center justify-between gap-4">
        <div className="flex items-center gap-3">
          <div className="p-2 rounded-lg bg-cyan-500/10 border border-cyan-500/30 text-cyan-400">
            <BarChart3 className="w-5 h-5" />
          </div>
          <div>
            <h2 className="text-sm font-semibold text-slate-100">
              SOC Analytics, Model Benchmarks & Reports
            </h2>
            <p className="text-xs text-slate-400">
              Evaluated on {evalMeta.total_samples ?? "—"} real CICIDS2017 flows (
              {evalMeta.test_samples ?? "—"} held-out test samples)
            </p>
          </div>
        </div>

        <a
          href={api.getExportCsvUrl()}
          target="_blank"
          rel="noreferrer"
          className="inline-flex items-center gap-2 px-4 py-2 rounded-lg bg-cyan-600 hover:bg-cyan-500 text-white text-xs font-semibold transition"
        >
          <Download className="w-4 h-4" />
          Export Security Report (CSV)
        </a>
      </div>

      {/* Model Comparison Cards */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-5">
        <div className="bg-[#0d1424] border border-slate-800/90 rounded-xl p-5 space-y-4">
          <div className="flex items-center justify-between">
            <h3 className="text-sm font-semibold text-slate-100">
              ML Model Evaluation (Random Forest vs XGBoost)
            </h3>
            <span className="text-[11px] font-mono text-cyan-400">CICIDS2017 BENCHMARK</span>
          </div>
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="bg-[#111a2e] text-slate-400 uppercase">
                <tr>
                  <th className="px-3 py-2">Metric</th>
                  <th className="px-3 py-2">Random Forest (Primary)</th>
                  <th className="px-3 py-2">XGBoost (Comparison)</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800 font-mono">
                <tr>
                  <td className="px-3 py-2 text-slate-300 font-sans">Accuracy</td>
                  <td className="px-3 py-2 text-cyan-300">{((rf.accuracy || 0) * 100).toFixed(2)}%</td>
                  <td className="px-3 py-2 text-blue-300">{((xgb.accuracy || 0) * 100).toFixed(2)}%</td>
                </tr>
                <tr>
                  <td className="px-3 py-2 text-slate-300 font-sans">Precision (Weighted)</td>
                  <td className="px-3 py-2 text-slate-200">{((rf.precision_weighted || 0) * 100).toFixed(2)}%</td>
                  <td className="px-3 py-2 text-slate-200">{((xgb.precision_weighted || 0) * 100).toFixed(2)}%</td>
                </tr>
                <tr>
                  <td className="px-3 py-2 text-slate-300 font-sans">Recall (Weighted)</td>
                  <td className="px-3 py-2 text-slate-200">{((rf.recall_weighted || 0) * 100).toFixed(2)}%</td>
                  <td className="px-3 py-2 text-slate-200">{((xgb.recall_weighted || 0) * 100).toFixed(2)}%</td>
                </tr>
                <tr>
                  <td className="px-3 py-2 text-slate-300 font-sans">F1-Score (Weighted)</td>
                  <td className="px-3 py-2 text-slate-200">{((rf.f1_weighted || 0) * 100).toFixed(2)}%</td>
                  <td className="px-3 py-2 text-slate-200">{((xgb.f1_weighted || 0) * 100).toFixed(2)}%</td>
                </tr>
                <tr>
                  <td className="px-3 py-2 text-slate-300 font-sans">False-Positive Rate (Test)</td>
                  <td className="px-3 py-2 text-emerald-300">{((rf.false_positive_rate || 0) * 100).toFixed(3)}%</td>
                  <td className="px-3 py-2 text-emerald-300">{((xgb.false_positive_rate || 0) * 100).toFixed(3)}%</td>
                </tr>
              </tbody>
            </table>
          </div>

          <div className="grid grid-cols-2 gap-3 pt-2 text-xs">
            <div className="bg-[#111a2e] border border-slate-800 rounded-lg p-3">
              <p className="text-slate-400">Live Simulation False Positives</p>
              <p className="text-lg font-mono font-semibold text-slate-100 mt-0.5">
                {summary.live_false_positive_count ?? 0} (
                {((summary.live_false_positive_rate || 0) * 100).toFixed(2)}%)
              </p>
            </div>
            <div className="bg-[#111a2e] border border-slate-800 rounded-lg p-3">
              <p className="text-slate-400">Blockchain Audit Stats</p>
              <p className="text-xs font-mono text-slate-200 mt-1">
                Verified: <span className="text-emerald-400">{bcStats.verified}</span> | Tampered:{" "}
                <span className="text-rose-400">{bcStats.tampered}</span> | Pending:{" "}
                <span className="text-amber-400">{bcStats.pending_or_error}</span>
              </p>
            </div>
          </div>
        </div>

        {/* Confusion Matrix */}
        <div className="bg-[#0d1424] border border-slate-800/90 rounded-xl p-5">
          <h3 className="text-sm font-semibold text-slate-100 mb-1">
            Random Forest Confusion Matrix (Held-Out Test Set)
          </h3>
          <p className="text-xs text-slate-400 mb-4">Rows = True Label, Columns = Predicted Label</p>
          {cm.length === 0 ? (
            <p className="text-xs text-slate-500">Model metadata unavailable.</p>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-center text-[11px] font-mono border-collapse">
                <thead>
                  <tr className="bg-[#111a2e] text-slate-400">
                    <th className="p-2 text-left">True \ Pred</th>
                    {labels.map((lbl) => (
                      <th key={lbl} className="p-2">
                        {lbl}
                      </th>
                    ))}
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800">
                  {cm.map((row, rIdx) => (
                    <tr key={labels[rIdx]}>
                      <td className="p-2 text-left font-semibold text-slate-300 bg-[#111a2e]">
                        {labels[rIdx]}
                      </td>
                      {row.map((val, cIdx) => (
                        <td
                          key={cIdx}
                          className={`p-2 ${
                            rIdx === cIdx
                              ? "bg-cyan-500/20 text-cyan-200 font-bold"
                              : val > 0
                              ? "bg-rose-500/10 text-rose-300"
                              : "text-slate-500"
                          }`}
                        >
                          {val}
                        </td>
                      ))}
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>
      </div>

      {/* Category & Trend Charts */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-5">
        <div className="bg-[#0d1424] border border-slate-800/90 rounded-xl p-5">
          <h3 className="text-sm font-semibold text-slate-100 mb-4">Total Attacks by Category</h3>
          <div className="h-60">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={categoryData}>
                <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                <XAxis dataKey="category" stroke="#64748b" tick={{ fontSize: 11 }} />
                <YAxis stroke="#64748b" tick={{ fontSize: 11 }} allowDecimals={false} />
                <Tooltip
                  contentStyle={{
                    backgroundColor: "#0f172a",
                    borderColor: "#1e293b",
                    borderRadius: "8px",
                    fontSize: "12px",
                  }}
                />
                <Bar dataKey="count" name="Attacks" fill="#06b6d4" radius={[6, 6, 0, 0]} />
              </BarChart>
            </ResponsiveContainer>
          </div>
        </div>

        <div className="bg-[#0d1424] border border-slate-800/90 rounded-xl p-5">
          <h3 className="text-sm font-semibold text-slate-100 mb-4">Daily Attack Trends</h3>
          <div className="h-60">
            <ResponsiveContainer width="100%" height="100%">
              <LineChart data={trends}>
                <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                <XAxis dataKey="date" stroke="#64748b" tick={{ fontSize: 11 }} />
                <YAxis stroke="#64748b" tick={{ fontSize: 11 }} allowDecimals={false} />
                <Tooltip
                  contentStyle={{
                    backgroundColor: "#0f172a",
                    borderColor: "#1e293b",
                    borderRadius: "8px",
                    fontSize: "12px",
                  }}
                />
                <Legend wrapperStyle={{ fontSize: "12px" }} />
                <Line type="monotone" dataKey="total" name="Total Alerts" stroke="#06b6d4" strokeWidth={2} />
                <Line type="monotone" dataKey="CRITICAL" name="Critical" stroke="#ef4444" strokeWidth={2} />
                <Line type="monotone" dataKey="HIGH" name="High" stroke="#f97316" strokeWidth={2} />
              </LineChart>
            </ResponsiveContainer>
          </div>
        </div>
      </div>
    </div>
  );
}
