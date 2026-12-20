import React, { useState } from "react";
import { Blocks, ShieldCheck, ShieldAlert, RefreshCw, FlaskConical } from "lucide-react";
import { IntegrityBadge, RiskBadge, formatTime, shortHash } from "../components/Badges";

export default function BlockchainAuditPage({
  auditData,
  onVerify,
  onTamperTest,
  onRefresh,
}) {
  const [busyId, setBusyId] = useState(null);
  const [lastResult, setLastResult] = useState(null);

  const blockchain = auditData?.blockchain || {};
  const items = auditData?.items || [];

  async function handleVerify(alertId) {
    setBusyId(alertId);
    try {
      const res = await onVerify(alertId);
      setLastResult(res);
    } finally {
      setBusyId(null);
    }
  }

  async function handleTamper(alertId) {
    setBusyId(alertId);
    try {
      const res = await onTamperTest(alertId);
      setLastResult({
        alert_id: alertId,
        status: "TAMPER_SIMULATED",
        message: res.message,
        onchain_hash: res.original_sha256_hash,
        recalculated_hash: res.recalculated_sha256_hash,
      });
    } finally {
      setBusyId(null);
    }
  }

  return (
    <div className="space-y-5">
      {/* Node Status Bar */}
      <div className="bg-[#0d1424] border border-slate-800/90 rounded-xl p-4 flex flex-wrap items-center justify-between gap-4">
        <div className="flex items-center gap-3">
          <div className="p-2 rounded-lg bg-blue-500/10 border border-blue-500/30 text-blue-400">
            <Blocks className="w-5 h-5" />
          </div>
          <div>
            <h2 className="text-sm font-semibold text-slate-100">
              Private Ethereum Integrity Ledger (Hardhat)
            </h2>
            <p className="text-xs text-slate-400 font-mono">
              Contract: {blockchain.contract_address || "Not deployed"} | Chain ID:{" "}
              {blockchain.chain_id ?? 31337} | Block #{blockchain.latest_block ?? "—"} | On-chain
              Records: {blockchain.onchain_alert_count ?? 0}
            </p>
          </div>
        </div>

        <div className="flex items-center gap-3">
          <span
            className={`text-xs font-semibold px-2.5 py-1 rounded border ${
              blockchain.connected
                ? "bg-emerald-500/10 text-emerald-300 border-emerald-500/35"
                : "bg-rose-500/10 text-rose-300 border-rose-500/35"
            }`}
          >
            {blockchain.connected ? "HARDHAT NODE CONNECTED" : "HARDHAT NODE OFFLINE"}
          </span>
          <button
            onClick={onRefresh}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 text-xs text-slate-200 border border-slate-700"
          >
            <RefreshCw className="w-3.5 h-3.5" />
            Refresh
          </button>
        </div>
      </div>

      {/* Verification / Tamper Feedback Banner */}
      {lastResult && (
        <div
          className={`rounded-xl p-4 border text-xs space-y-2 ${
            lastResult.status === "VERIFIED"
              ? "bg-emerald-950/30 border-emerald-500/40 text-emerald-200"
              : lastResult.status === "TAMPERED"
              ? "bg-rose-950/40 border-rose-500/50 text-rose-200"
              : "bg-amber-950/30 border-amber-500/40 text-amber-200"
          }`}
        >
          <div className="flex items-center justify-between">
            <div className="flex items-center gap-2 font-semibold text-sm">
              {lastResult.status === "VERIFIED" ? (
                <ShieldCheck className="w-5 h-5 text-emerald-400" />
              ) : (
                <ShieldAlert className="w-5 h-5 text-rose-400" />
              )}
              <span>
                {lastResult.alert_id}: {lastResult.status}
              </span>
            </div>
            <button
              onClick={() => setLastResult(null)}
              className="text-slate-400 hover:text-slate-200"
            >
              Dismiss
            </button>
          </div>
          <p>{lastResult.message}</p>
          <div className="grid grid-cols-1 md:grid-cols-2 gap-2 font-mono text-[11px] pt-1">
            <div className="bg-black/30 rounded p-2">
              <span className="text-slate-400 block">On-Chain Immutable SHA-256:</span>
              <span className="break-all">{lastResult.onchain_hash || "—"}</span>
            </div>
            <div className="bg-black/30 rounded p-2">
              <span className="text-slate-400 block">Recalculated PostgreSQL SHA-256:</span>
              <span className="break-all">{lastResult.recalculated_hash || "—"}</span>
            </div>
          </div>
        </div>
      )}

      {/* Audit Table */}
      <div className="bg-[#0d1424] border border-slate-800/90 rounded-xl overflow-hidden">
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="bg-[#111a2e] text-slate-400 uppercase tracking-wider">
              <tr>
                <th className="px-4 py-3">Alert ID</th>
                <th className="px-4 py-3">Severity</th>
                <th className="px-4 py-3">SHA-256 Hash</th>
                <th className="px-4 py-3">Tx Hash</th>
                <th className="px-4 py-3">Block</th>
                <th className="px-4 py-3">Tx Status</th>
                <th className="px-4 py-3">Integrity</th>
                <th className="px-4 py-3 text-right">Audit Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/70">
              {items.length === 0 ? (
                <tr>
                  <td colSpan={8} className="px-4 py-10 text-center text-slate-500">
                    No alerts recorded on the blockchain yet.
                  </td>
                </tr>
              ) : (
                items.map((row) => {
                  const hashMismatch =
                    row.original_sha256_hash !== row.current_recalculated_hash;
                  return (
                    <tr key={row.alert_id} className="hover:bg-slate-800/40 transition">
                      <td className="px-4 py-3">
                        <div className="font-mono text-cyan-300">{row.alert_id}</div>
                        <div className="text-[11px] text-slate-400">
                          {row.attack_category} &bull; {formatTime(row.timestamp)}
                        </div>
                      </td>
                      <td className="px-4 py-3">
                        <RiskBadge level={row.severity} />
                      </td>
                      <td className="px-4 py-3 font-mono text-[11px]">
                        <div className="text-slate-200" title={row.original_sha256_hash}>
                          Orig: {shortHash(row.original_sha256_hash, 12, 8)}
                        </div>
                        {hashMismatch && (
                          <div
                            className="text-rose-400"
                            title={row.current_recalculated_hash}
                          >
                            Curr: {shortHash(row.current_recalculated_hash, 12, 8)}
                          </div>
                        )}
                      </td>
                      <td className="px-4 py-3 font-mono text-[11px] text-slate-300" title={row.tx_hash || ""}>
                        {shortHash(row.tx_hash, 10, 8)}
                      </td>
                      <td className="px-4 py-3 font-mono text-slate-300">
                        {row.block_number ?? "—"}
                      </td>
                      <td className="px-4 py-3 font-mono text-slate-300">{row.tx_status}</td>
                      <td className="px-4 py-3">
                        <IntegrityBadge status={row.integrity_status} />
                      </td>
                      <td className="px-4 py-3 text-right space-x-2 whitespace-nowrap">
                        <button
                          onClick={() => handleVerify(row.alert_id)}
                          disabled={busyId === row.alert_id}
                          className="inline-flex items-center gap-1 px-2.5 py-1 rounded bg-cyan-600/20 hover:bg-cyan-600/35 border border-cyan-500/40 text-cyan-300 font-medium transition disabled:opacity-50"
                        >
                          <ShieldCheck className="w-3.5 h-3.5" />
                          Verify Integrity
                        </button>
                        <button
                          onClick={() => handleTamper(row.alert_id)}
                          disabled={busyId === row.alert_id}
                          className="inline-flex items-center gap-1 px-2.5 py-1 rounded bg-rose-600/20 hover:bg-rose-600/35 border border-rose-500/40 text-rose-300 font-medium transition disabled:opacity-50"
                          title="Controlled demonstration: modifies DB record without touching Ethereum"
                        >
                          <FlaskConical className="w-3.5 h-3.5" />
                          Tamper Test
                        </button>
                      </td>
                    </tr>
                  );
                })
              )}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}
