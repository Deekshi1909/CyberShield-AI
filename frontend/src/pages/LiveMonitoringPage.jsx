import React, { useState } from "react";
import { Radio } from "lucide-react";
import { CategoryBadge, EvidenceBadge, formatTime } from "../components/Badges";

export default function LiveMonitoringPage({ traffic }) {
  const [sourceFilter, setSourceFilter] = useState("ALL");

  const filtered = traffic.filter((rec) => {
    if (sourceFilter === "LIVE") return !rec.is_simulated;
    if (sourceFilter === "SIMULATION") return rec.is_simulated;
    return true;
  });

  return (
    <div className="space-y-4">
      <div className="bg-[#0d1424] border border-slate-800/90 rounded-xl p-4 flex flex-wrap items-center justify-between gap-3">
        <div className="flex items-center gap-3">
          <div className="p-2 rounded-lg bg-cyan-500/10 border border-cyan-500/30 text-cyan-400">
            <Radio className="w-5 h-5" />
          </div>
          <div>
            <h2 className="text-sm font-semibold text-slate-100">Live Network Telemetry Stream</h2>
            <p className="text-xs text-slate-400">
              Combined live sensor flows and synthetic simulator flows, tagged by evidence source
            </p>
          </div>
        </div>
        <div className="flex items-center gap-3 text-xs">
          <select
            value={sourceFilter}
            onChange={(e) => setSourceFilter(e.target.value)}
            className="bg-[#111a2e] border border-slate-700 rounded-md px-2.5 py-1.5 text-slate-200"
          >
            <option value="ALL">All Sources</option>
            <option value="LIVE">Live Network Only</option>
            <option value="SIMULATION">Simulation Only</option>
          </select>
          <span className="font-mono text-slate-400">
            Showing {filtered.length} records
          </span>
        </div>
      </div>

      <div className="bg-[#0d1424] border border-slate-800/90 rounded-xl overflow-hidden">
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="bg-[#111a2e] text-slate-400 uppercase tracking-wider">
              <tr>
                <th className="px-4 py-3">Timestamp</th>
                <th className="px-4 py-3">Evidence Source</th>
                <th className="px-4 py-3">Source IP</th>
                <th className="px-4 py-3">Destination IP</th>
                <th className="px-4 py-3">Protocol</th>
                <th className="px-4 py-3">Packets / Bytes</th>
                <th className="px-4 py-3">Prediction</th>
                <th className="px-4 py-3">Confidence</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/70">
              {filtered.length === 0 ? (
                <tr>
                  <td colSpan={8} className="px-4 py-10 text-center text-slate-500">
                    Waiting for network flows. Start the Device 1 Sensor or Simulation above.
                  </td>
                </tr>
              ) : (
                [...filtered].reverse().map((rec) => (
                  <tr
                    key={rec.record_id}
                    className={
                      rec.is_attack
                        ? "bg-rose-950/15 hover:bg-rose-950/25 transition"
                        : "hover:bg-slate-800/40 transition"
                    }
                  >
                    <td className="px-4 py-2.5 font-mono text-slate-400">
                      {formatTime(rec.timestamp)}
                    </td>
                    <td className="px-4 py-2.5">
                      <EvidenceBadge source={rec.evidence_source || (rec.is_simulated ? "SIMULATION" : "PACKET_CAPTURE")} />
                    </td>
                    <td className="px-4 py-2.5 font-mono text-slate-200">
                      {rec.src_ip}:{rec.src_port}
                    </td>
                    <td className="px-4 py-2.5 font-mono text-slate-200">
                      {rec.dst_ip}:{rec.dst_port}
                    </td>
                    <td className="px-4 py-2.5 font-mono text-cyan-300">{rec.protocol}</td>
                    <td className="px-4 py-2.5 font-mono text-slate-300">
                      {rec.packet_count} pkts / {rec.bytes_transferred} B
                    </td>
                    <td className="px-4 py-2.5">
                      <CategoryBadge category={rec.predicted_category} />
                    </td>
                    <td className="px-4 py-2.5 font-mono text-slate-100">
                      {(rec.confidence_score * 100).toFixed(1)}%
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
