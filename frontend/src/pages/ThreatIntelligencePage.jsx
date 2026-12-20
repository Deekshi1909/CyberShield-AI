import React from "react";
import { GitBranch, AlertCircle, Clock } from "lucide-react";
import { CategoryBadge, RiskBadge, formatTime } from "../components/Badges";

export default function ThreatIntelligencePage({ correlations }) {
  return (
    <div className="space-y-5">
      <div className="bg-[#0d1424] border border-slate-800/90 rounded-xl p-4 flex flex-wrap items-center justify-between gap-3">
        <div className="flex items-center gap-3">
          <div className="p-2 rounded-lg bg-blue-500/10 border border-blue-500/30 text-blue-400">
            <GitBranch className="w-5 h-5" />
          </div>
          <div>
            <h2 className="text-sm font-semibold text-slate-100">
              Threat Correlation & Attack Sequences
            </h2>
            <p className="text-xs text-slate-400">
              Events grouped by source IP, target system, temporal proximity, and escalation pattern
            </p>
          </div>
        </div>
        <div className="flex items-center gap-2 text-[11px] text-amber-300 bg-amber-500/10 border border-amber-500/30 rounded-lg px-3 py-1.5">
          <AlertCircle className="w-4 h-4 shrink-0" />
          <span>
            Correlated events indicate potential linkage; analyst confirmation is required before attributing to one actor.
          </span>
        </div>
      </div>

      {correlations.length === 0 ? (
        <div className="bg-[#0d1424] border border-slate-800/90 rounded-xl p-12 text-center text-xs text-slate-500">
          No correlated threat sequences detected yet.
        </div>
      ) : (
        <div className="space-y-4">
          {correlations.map((grp) => (
            <div
              key={grp.correlation_group_id}
              className="bg-[#0d1424] border border-slate-800/90 rounded-xl p-5 space-y-4"
            >
              <div className="flex flex-wrap items-start justify-between gap-3">
                <div>
                  <div className="flex items-center gap-2">
                    <span className="font-mono text-xs text-cyan-400">
                      {grp.correlation_group_id}
                    </span>
                    <RiskBadge level={grp.highest_risk_level} />
                    <span className="text-xs font-mono text-slate-400">
                      Peak Risk: {grp.highest_risk_score}/100
                    </span>
                  </div>
                  <h3 className="text-sm font-semibold text-slate-100 mt-1">
                    {grp.sequence_title}
                  </h3>
                  <p className="text-xs text-slate-400 mt-0.5">
                    Primary Source: <span className="font-mono text-slate-200">{grp.primary_src_ip}</span>{" "}
                    &rarr; Target:{" "}
                    <span className="text-slate-200">{grp.target_asset_name}</span>{" "}
                    (<span className="font-mono text-slate-400">{grp.target_dst_ip}</span>)
                  </p>
                </div>

                <div className="flex flex-wrap gap-1.5">
                  {(grp.attack_stages || []).map((stage) => (
                    <CategoryBadge key={stage} category={stage} />
                  ))}
                </div>
              </div>

              <div className="flex flex-wrap gap-2 text-[11px]">
                {(grp.correlation_reasons || []).map((reason, idx) => (
                  <span
                    key={idx}
                    className="px-2.5 py-1 rounded bg-[#111a2e] border border-slate-800 text-slate-300"
                  >
                    {reason}
                  </span>
                ))}
              </div>

              {/* Vertical Event Timeline */}
              <div className="relative pl-5 border-l border-slate-700 space-y-3 pt-1">
                {(grp.timeline || []).map((ev) => (
                  <div key={ev.alert_id} className="relative">
                    <span className="absolute -left-[25px] top-1.5 h-2.5 w-2.5 rounded-full bg-cyan-400 ring-4 ring-[#0d1424]" />
                    <div className="bg-[#111a2e] border border-slate-800 rounded-lg p-3 flex flex-wrap items-center justify-between gap-2 text-xs">
                      <div className="flex items-center gap-3">
                        <span className="inline-flex items-center gap-1 font-mono text-slate-400">
                          <Clock className="w-3 h-3" />
                          {formatTime(ev.timestamp)}
                        </span>
                        <span className="font-mono text-cyan-300">{ev.alert_id}</span>
                        <CategoryBadge category={ev.attack_category} />
                      </div>
                      <div className="flex items-center gap-3 font-mono text-[11px] text-slate-300">
                        <span>
                          {ev.src_ip} &rarr; {ev.dst_ip}:{ev.dst_port}
                        </span>
                        <span>Conf: {(ev.confidence_score * 100).toFixed(1)}%</span>
                        <RiskBadge level={ev.risk_level} />
                      </div>
                    </div>
                  </div>
                ))}
              </div>
            </div>
          ))}
        </div>
      )}
    </div>
  );
}
