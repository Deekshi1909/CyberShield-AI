import React from "react";
import {
  Activity,
  AlertTriangle,
  ShieldAlert,
  ShieldCheck,
  CheckCircle2,
  Blocks,
} from "lucide-react";
import {
  ResponsiveContainer,
  AreaChart,
  Area,
  XAxis,
  YAxis,
  CartesianGrid,
  Tooltip,
  PieChart,
  Pie,
  Cell,
  BarChart,
  Bar,
  Legend,
} from "recharts";
import { CategoryBadge, IntegrityBadge, RiskBadge, formatTime } from "../components/Badges";

const CATEGORY_COLORS = {
  "PORT SCAN": "#06b6d4",
  "BRUTE FORCE": "#f59e0b",
  "SQL INJECTION": "#a855f7",
  DOS: "#ef4444",
};

const SEVERITY_COLORS = {
  CRITICAL: "#ef4444",
  HIGH: "#f97316",
  MEDIUM: "#f59e0b",
  LOW: "#38bdf8",
};

function KpiCard({ title, value, subtitle, icon: Icon, accent = "text-cyan-400" }) {
  return (
    <div className="bg-[#0d1424] border border-slate-800/90 rounded-xl p-4 flex items-start justify-between">
      <div>
        <p className="text-xs font-medium text-slate-400 uppercase tracking-wider">{title}</p>
        <p className="text-2xl font-bold text-slate-100 mt-1.5 font-mono">{value}</p>
        {subtitle && <p className="text-xs text-slate-400 mt-1">{subtitle}</p>}
      </div>
      <div className={`p-2.5 rounded-lg bg-[#111a2e] border border-slate-800 ${accent}`}>
        <Icon className="w-5 h-5" />
      </div>
    </div>
  );
}

export default function DashboardPage({
  summary,
  recentTraffic,
  recentAlerts,
  blockchain,
  onSelectAlert,
}) {
  const totalRecords = summary?.total_records ?? 0;
  const totalAttacks = summary?.total_attacks ?? 0;
  const normalTraffic = summary?.normal_traffic ?? 0;
  const criticalAlerts = summary?.critical_alerts ?? 0;
  const highAlerts = summary?.high_alerts ?? 0;
  const bcStats = summary?.blockchain_stats || { verified: 0, tampered: 0, pending_or_error: 0 };

  // Build live traffic timeline buckets from recent traffic
  const trafficTimeline = recentTraffic.slice(-24).map((rec, idx) => ({
    time: formatTime(rec.timestamp),
    idx,
    packets: rec.packet_count,
    attackTraffic: rec.is_attack ? rec.packet_count : 0,
    normalTraffic: !rec.is_attack ? rec.packet_count : 0,
  }));

  const attackPieData = Object.entries(summary?.attacks_by_category || {}).map(([name, value]) => ({
    name,
    value,
  }));

  const severityBarData = ["CRITICAL", "HIGH", "MEDIUM", "LOW"].map((lvl) => ({
    level: lvl,
    count: summary?.severity_distribution?.[lvl] ?? 0,
  }));

  return (
    <div className="space-y-6">
      {/* KPI Row */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 xl:grid-cols-6 gap-4">
        <KpiCard
          title="Network Records"
          value={totalRecords}
          subtitle="Processed flows"
          icon={Activity}
          accent="text-cyan-400"
        />
        <KpiCard
          title="Detected Attacks"
          value={totalAttacks}
          subtitle={totalRecords ? `${((totalAttacks / totalRecords) * 100).toFixed(1)}% of traffic` : "0%"}
          icon={ShieldAlert}
          accent="text-rose-400"
        />
        <KpiCard
          title="Normal Traffic"
          value={normalTraffic}
          subtitle="BENIGN flows"
          icon={CheckCircle2}
          accent="text-emerald-400"
        />
        <KpiCard
          title="Critical Alerts"
          value={criticalAlerts}
          subtitle="Immediate triage"
          icon={AlertTriangle}
          accent="text-rose-500"
        />
        <KpiCard
          title="High-Risk Alerts"
          value={highAlerts}
          subtitle="Priority queue"
          icon={ShieldCheck}
          accent="text-orange-400"
        />
        <KpiCard
          title="Blockchain Audit"
          value={`${bcStats.verified}/${summary?.total_alerts ?? 0}`}
          subtitle={
            bcStats.tampered > 0
              ? `${bcStats.tampered} TAMPERED DETECTED`
              : blockchain?.connected
              ? `Hardhat Block #${blockchain.latest_block ?? 0}`
              : "Node offline"
          }
          icon={Blocks}
          accent={bcStats.tampered > 0 ? "text-rose-400" : "text-blue-400"}
        />
      </div>

      {/* Charts Row 1 */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-5">
        <div className="lg:col-span-2 bg-[#0d1424] border border-slate-800/90 rounded-xl p-5">
          <div className="flex items-center justify-between mb-4">
            <div>
              <h3 className="text-sm font-semibold text-slate-100">Live Network Traffic Volume</h3>
              <p className="text-xs text-slate-400">Packet volume across normal vs malicious flows</p>
            </div>
            <span className="text-[11px] font-mono text-cyan-400">REAL-TIME STREAM</span>
          </div>
          <div className="h-64">
            <ResponsiveContainer width="100%" height="100%">
              <AreaChart data={trafficTimeline}>
                <defs>
                  <linearGradient id="normGrad" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="5%" stopColor="#06b6d4" stopOpacity={0.35} />
                    <stop offset="95%" stopColor="#06b6d4" stopOpacity={0} />
                  </linearGradient>
                  <linearGradient id="atkGrad" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="5%" stopColor="#ef4444" stopOpacity={0.4} />
                    <stop offset="95%" stopColor="#ef4444" stopOpacity={0} />
                  </linearGradient>
                </defs>
                <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                <XAxis dataKey="time" stroke="#64748b" tick={{ fontSize: 11 }} />
                <YAxis stroke="#64748b" tick={{ fontSize: 11 }} />
                <Tooltip
                  contentStyle={{
                    backgroundColor: "#0f172a",
                    borderColor: "#1e293b",
                    borderRadius: "8px",
                    fontSize: "12px",
                  }}
                />
                <Legend wrapperStyle={{ fontSize: "12px" }} />
                <Area
                  type="monotone"
                  dataKey="normalTraffic"
                  name="Normal Packets"
                  stroke="#06b6d4"
                  fillOpacity={1}
                  fill="url(#normGrad)"
                />
                <Area
                  type="monotone"
                  dataKey="attackTraffic"
                  name="Suspicious Packets"
                  stroke="#ef4444"
                  fillOpacity={1}
                  fill="url(#atkGrad)"
                />
              </AreaChart>
            </ResponsiveContainer>
          </div>
        </div>

        <div className="bg-[#0d1424] border border-slate-800/90 rounded-xl p-5">
          <h3 className="text-sm font-semibold text-slate-100">Attack Distribution</h3>
          <p className="text-xs text-slate-400 mb-4">ML-classified threat categories</p>
          <div className="h-64">
            {attackPieData.length === 0 ? (
              <div className="h-full flex items-center justify-center text-xs text-slate-500">
                Start simulation to populate attack telemetry
              </div>
            ) : (
              <ResponsiveContainer width="100%" height="100%">
                <PieChart>
                  <Pie
                    data={attackPieData}
                    dataKey="value"
                    nameKey="name"
                    cx="50%"
                    cy="50%"
                    innerRadius={52}
                    outerRadius={82}
                    paddingAngle={3}
                  >
                    {attackPieData.map((entry) => (
                      <Cell
                        key={entry.name}
                        fill={CATEGORY_COLORS[entry.name] || "#3b82f6"}
                      />
                    ))}
                  </Pie>
                  <Tooltip
                    contentStyle={{
                      backgroundColor: "#0f172a",
                      borderColor: "#1e293b",
                      borderRadius: "8px",
                      fontSize: "12px",
                    }}
                  />
                  <Legend wrapperStyle={{ fontSize: "11px" }} />
                </PieChart>
              </ResponsiveContainer>
            )}
          </div>
        </div>
      </div>

      {/* Charts Row 2 */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-5">
        <div className="bg-[#0d1424] border border-slate-800/90 rounded-xl p-5">
          <h3 className="text-sm font-semibold text-slate-100">Attack Frequency by Category</h3>
          <p className="text-xs text-slate-400 mb-4">Cumulative detections per threat vector</p>
          <div className="h-56">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={attackPieData}>
                <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                <XAxis dataKey="name" stroke="#64748b" tick={{ fontSize: 11 }} />
                <YAxis stroke="#64748b" tick={{ fontSize: 11 }} allowDecimals={false} />
                <Tooltip
                  contentStyle={{
                    backgroundColor: "#0f172a",
                    borderColor: "#1e293b",
                    borderRadius: "8px",
                    fontSize: "12px",
                  }}
                />
                <Bar dataKey="value" name="Detections" radius={[6, 6, 0, 0]}>
                  {attackPieData.map((entry) => (
                    <Cell
                      key={entry.name}
                      fill={CATEGORY_COLORS[entry.name] || "#3b82f6"}
                    />
                  ))}
                </Bar>
              </BarChart>
            </ResponsiveContainer>
          </div>
        </div>

        <div className="bg-[#0d1424] border border-slate-800/90 rounded-xl p-5">
          <h3 className="text-sm font-semibold text-slate-100">Threat Severity Distribution</h3>
          <p className="text-xs text-slate-400 mb-4">Risk-scored alert breakdown (CRITICAL to LOW)</p>
          <div className="h-56">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={severityBarData}>
                <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                <XAxis dataKey="level" stroke="#64748b" tick={{ fontSize: 11 }} />
                <YAxis stroke="#64748b" tick={{ fontSize: 11 }} allowDecimals={false} />
                <Tooltip
                  contentStyle={{
                    backgroundColor: "#0f172a",
                    borderColor: "#1e293b",
                    borderRadius: "8px",
                    fontSize: "12px",
                  }}
                />
                <Bar dataKey="count" name="Alerts" radius={[6, 6, 0, 0]}>
                  {severityBarData.map((entry) => (
                    <Cell
                      key={entry.level}
                      fill={SEVERITY_COLORS[entry.level] || "#3b82f6"}
                    />
                  ))}
                </Bar>
              </BarChart>
            </ResponsiveContainer>
          </div>
        </div>
      </div>

      {/* Recent Alerts Table */}
      <div className="bg-[#0d1424] border border-slate-800/90 rounded-xl overflow-hidden">
        <div className="px-5 py-4 border-b border-slate-800 flex items-center justify-between">
          <div>
            <h3 className="text-sm font-semibold text-slate-100">Recent Security Alerts</h3>
            <p className="text-xs text-slate-400">
              Click any alert to inspect SHAP explanations and blockchain audit details
            </p>
          </div>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="bg-[#111a2e] text-slate-400 uppercase tracking-wider">
              <tr>
                <th className="px-4 py-3">Alert ID</th>
                <th className="px-4 py-3">Time</th>
                <th className="px-4 py-3">Category</th>
                <th className="px-4 py-3">Source IP</th>
                <th className="px-4 py-3">Target System</th>
                <th className="px-4 py-3">Confidence</th>
                <th className="px-4 py-3">Risk</th>
                <th className="px-4 py-3">Integrity</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/70">
              {recentAlerts.length === 0 ? (
                <tr>
                  <td colSpan={8} className="px-4 py-8 text-center text-slate-500">
                    No security alerts recorded yet. Click Start Simulation to begin.
                  </td>
                </tr>
              ) : (
                recentAlerts.slice(0, 8).map((a) => (
                  <tr
                    key={a.alert_id}
                    onClick={() => onSelectAlert(a)}
                    className="hover:bg-slate-800/40 cursor-pointer transition"
                  >
                    <td className="px-4 py-3 font-mono text-cyan-300">{a.alert_id}</td>
                    <td className="px-4 py-3 text-slate-400 font-mono">{formatTime(a.timestamp)}</td>
                    <td className="px-4 py-3">
                      <CategoryBadge category={a.attack_category} />
                    </td>
                    <td className="px-4 py-3 font-mono text-slate-200">{a.src_ip}</td>
                    <td className="px-4 py-3 text-slate-300">
                      {a.dst_asset_name}{" "}
                      <span className="text-slate-500 font-mono">({a.dst_ip}:{a.dst_port})</span>
                    </td>
                    <td className="px-4 py-3 font-mono text-slate-200">
                      {(a.confidence_score * 100).toFixed(1)}%
                    </td>
                    <td className="px-4 py-3">
                      <RiskBadge level={a.risk_level} />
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
    </div>
  );
}
