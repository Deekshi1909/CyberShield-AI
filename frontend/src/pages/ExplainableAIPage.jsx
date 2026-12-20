import React from "react";
import { BrainCircuit } from "lucide-react";
import {
  ResponsiveContainer,
  BarChart,
  Bar,
  XAxis,
  YAxis,
  CartesianGrid,
  Tooltip,
  ReferenceLine,
  Cell,
} from "recharts";
import { CategoryBadge, EvidenceBadge, RiskBadge } from "../components/Badges";

export default function ExplainableAIPage({ alerts, selectedAlert, onSelectAlert }) {
  const active = selectedAlert || alerts[0] || null;
  const expl = active?.explanation || null;
  const topFeatures = expl?.top_features || [];

  const chartData = [...topFeatures]
    .reverse()
    .map((f) => ({
      name: f.display_name,
      shap: f.shap_value,
      value: f.feature_value,
    }));

  return (
    <div className="space-y-5">
      {/* Selector Bar */}
      <div className="bg-[#0d1424] border border-slate-800/90 rounded-xl p-4 flex flex-wrap items-center justify-between gap-4">
        <div className="flex items-center gap-3">
          <div className="p-2 rounded-lg bg-cyan-500/10 border border-cyan-500/30 text-cyan-400">
            <BrainCircuit className="w-5 h-5" />
          </div>
          <div>
            <h2 className="text-sm font-semibold text-slate-100">
              Explainable AI (SHAP TreeExplainer)
            </h2>
            <p className="text-xs text-slate-400">
              Actual feature attributions from the trained Random Forest classifier
            </p>
          </div>
        </div>

        <select
          value={active?.alert_id || ""}
          onChange={(e) => {
            const found = alerts.find((a) => a.alert_id === e.target.value);
            if (found) onSelectAlert(found);
          }}
          className="bg-[#111a2e] border border-slate-700 rounded-lg px-3 py-2 text-xs text-slate-200 min-w-[260px]"
        >
          {alerts.length === 0 && <option value="">No alerts available yet</option>}
          {alerts.map((a) => (
            <option key={a.alert_id} value={a.alert_id}>
              {a.alert_id} — {a.attack_category} ({(a.confidence_score * 100).toFixed(1)}%)
            </option>
          ))}
        </select>
      </div>

      {!active || !expl ? (
        <div className="bg-[#0d1424] border border-slate-800/90 rounded-xl p-12 text-center text-xs text-slate-500">
          Generate or select a detected security alert to view its real SHAP explanation.
        </div>
      ) : (
        <>
          {/* Prediction Summary */}
          <div className="grid grid-cols-1 md:grid-cols-4 gap-4">
            <div className="bg-[#0d1424] border border-slate-800/90 rounded-xl p-4">
              <p className="text-xs text-slate-400">Predicted Class &amp; Evidence</p>
              <div className="mt-2 flex flex-wrap items-center gap-2">
                <CategoryBadge category={expl.predicted_label} />
                <EvidenceBadge source={active.evidence_source || "SIMULATION"} />
              </div>
              <p className="text-[11px] text-slate-400 mt-1.5">{expl.explainer_type}</p>
            </div>
            <div className="bg-[#0d1424] border border-slate-800/90 rounded-xl p-4">
              <p className="text-xs text-slate-400">Model Confidence</p>
              <p className="text-xl font-bold font-mono text-cyan-300 mt-1">
                {(expl.confidence * 100).toFixed(2)}%
              </p>
            </div>
            <div className="bg-[#0d1424] border border-slate-800/90 rounded-xl p-4">
              <p className="text-xs text-slate-400">SHAP Base Value</p>
              <p className="text-xl font-bold font-mono text-slate-200 mt-1">
                {expl.base_value}
              </p>
            </div>
            <div className="bg-[#0d1424] border border-slate-800/90 rounded-xl p-4">
              <p className="text-xs text-slate-400">Risk Priority (Separate)</p>
              <div className="flex items-center gap-2 mt-1.5">
                <RiskBadge level={active.risk_level} />
                <span className="font-mono text-sm text-slate-200">{active.risk_score}/100</span>
              </div>
            </div>
          </div>

          <div className="bg-[#0d1424] border border-slate-800/90 rounded-xl p-4 text-xs text-slate-300">
            <span className="font-semibold text-cyan-400">SHAP Summary: </span>
            {expl.summary}
          </div>

          {/* SHAP Chart + Positive/Negative Factors */}
          <div className="grid grid-cols-1 lg:grid-cols-3 gap-5">
            <div className="lg:col-span-2 bg-[#0d1424] border border-slate-800/90 rounded-xl p-5">
              <h3 className="text-sm font-semibold text-slate-100">
                Feature Impact on Prediction (SHAP Values)
              </h3>
              <p className="text-xs text-slate-400 mb-4">
                Positive values push toward {expl.predicted_label}; negative values push away
              </p>
              <div className="h-80">
                <ResponsiveContainer width="100%" height="100%">
                  <BarChart data={chartData} layout="vertical" margin={{ left: 30, right: 20 }}>
                    <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                    <XAxis type="number" stroke="#64748b" tick={{ fontSize: 11 }} />
                    <YAxis
                      type="category"
                      dataKey="name"
                      width={165}
                      stroke="#94a3b8"
                      tick={{ fontSize: 11 }}
                    />
                    <ReferenceLine x={0} stroke="#475569" />
                    <Tooltip
                      contentStyle={{
                        backgroundColor: "#0f172a",
                        borderColor: "#1e293b",
                        borderRadius: "8px",
                        fontSize: "12px",
                      }}
                      formatter={(val, _name, item) => [
                        `${val >= 0 ? "+" : ""}${val} (value: ${item.payload.value})`,
                        "SHAP Contribution",
                      ]}
                    />
                    <Bar dataKey="shap" radius={[4, 4, 4, 4]}>
                      {chartData.map((entry) => (
                        <Cell
                          key={entry.name}
                          fill={entry.shap >= 0 ? "#06b6d4" : "#64748b"}
                        />
                      ))}
                    </Bar>
                  </BarChart>
                </ResponsiveContainer>
              </div>
            </div>

            <div className="bg-[#0d1424] border border-slate-800/90 rounded-xl p-5 space-y-4">
              <div>
                <h4 className="text-xs font-semibold uppercase tracking-wider text-cyan-400 mb-2">
                  Supporting Factors (+SHAP)
                </h4>
                <div className="space-y-2">
                  {(expl.positive_factors || []).map((f) => (
                    <div
                      key={f.feature}
                      className="bg-[#111a2e] border border-slate-800 rounded-lg p-2.5 text-xs flex justify-between items-center"
                    >
                      <div>
                        <p className="text-slate-200 font-medium">{f.display_name}</p>
                        <p className="text-slate-400 font-mono text-[11px]">val: {f.feature_value}</p>
                      </div>
                      <span className="font-mono text-cyan-300 font-semibold">
                        +{f.shap_value.toFixed(4)}
                      </span>
                    </div>
                  ))}
                </div>
              </div>

              <div>
                <h4 className="text-xs font-semibold uppercase tracking-wider text-slate-400 mb-2">
                  Counteracting Factors (-SHAP)
                </h4>
                <div className="space-y-2">
                  {(expl.negative_factors || []).length === 0 ? (
                    <p className="text-xs text-slate-500">No significant negative contributions.</p>
                  ) : (
                    expl.negative_factors.map((f) => (
                      <div
                        key={f.feature}
                        className="bg-[#111a2e] border border-slate-800 rounded-lg p-2.5 text-xs flex justify-between items-center"
                      >
                        <div>
                          <p className="text-slate-200 font-medium">{f.display_name}</p>
                          <p className="text-slate-400 font-mono text-[11px]">val: {f.feature_value}</p>
                        </div>
                        <span className="font-mono text-slate-300 font-semibold">
                          {f.shap_value.toFixed(4)}
                        </span>
                      </div>
                    ))
                  )}
                </div>
              </div>
            </div>
          </div>
        </>
      )}
    </div>
  );
}
