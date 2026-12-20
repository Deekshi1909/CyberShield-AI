import React from "react";

export function RiskBadge({ level }) {
  const styles = {
    CRITICAL: "bg-rose-500/15 text-rose-300 border-rose-500/40",
    HIGH: "bg-orange-500/15 text-orange-300 border-orange-500/40",
    MEDIUM: "bg-amber-500/15 text-amber-300 border-amber-500/40",
    LOW: "bg-sky-500/15 text-sky-300 border-sky-500/40",
  };
  return (
    <span
      className={`inline-flex items-center px-2 py-0.5 rounded text-xs font-semibold border ${
        styles[level] || "bg-slate-700/40 text-slate-300 border-slate-600"
      }`}
    >
      {level}
    </span>
  );
}

export function IntegrityBadge({ status }) {
  const styles = {
    VERIFIED: "bg-emerald-500/15 text-emerald-300 border-emerald-500/40",
    TAMPERED: "bg-rose-500/20 text-rose-300 border-rose-500/50 animate-pulse",
    PENDING: "bg-amber-500/15 text-amber-300 border-amber-500/40",
    ERROR: "bg-slate-600/25 text-slate-300 border-slate-500/40",
  };
  return (
    <span
      className={`inline-flex items-center px-2 py-0.5 rounded text-xs font-semibold border ${
        styles[status] || styles.PENDING
      }`}
    >
      {status || "PENDING"}
    </span>
  );
}

export function CategoryBadge({ category }) {
  const styles = {
    BENIGN: "bg-emerald-500/10 text-emerald-300 border-emerald-500/30",
    "PORT SCAN": "bg-cyan-500/15 text-cyan-300 border-cyan-500/35",
    "BRUTE FORCE": "bg-amber-500/15 text-amber-300 border-amber-500/35",
    "SQL INJECTION": "bg-purple-500/15 text-purple-300 border-purple-500/35",
    DOS: "bg-rose-500/15 text-rose-300 border-rose-500/35",
  };
  return (
    <span
      className={`inline-flex items-center px-2 py-0.5 rounded text-xs font-medium border ${
        styles[category] || "bg-slate-700/40 text-slate-300 border-slate-600"
      }`}
    >
      {category}
    </span>
  );
}

export function EvidenceBadge({ source }) {
  const map = {
    PACKET_CAPTURE: {
      label: "PACKET CAPTURE",
      cls: "bg-emerald-500/15 text-emerald-300 border-emerald-500/40",
    },
    FLOW_AGGREGATION: {
      label: "FLOW AGGREGATION",
      cls: "bg-cyan-500/15 text-cyan-300 border-cyan-500/40",
    },
    APPLICATION_LOG: {
      label: "APPLICATION LOG",
      cls: "bg-indigo-500/15 text-indigo-300 border-indigo-500/40",
    },
    SIMULATION: {
      label: "SIMULATION",
      cls: "bg-slate-600/25 text-slate-300 border-slate-500/40",
    },
  };
  const info = map[source] || map.SIMULATION;
  return (
    <span
      className={`inline-flex items-center px-2 py-0.5 rounded text-[10px] font-mono font-semibold border ${info.cls}`}
    >
      {info.label}
    </span>
  );
}

export function formatTime(iso) {
  if (!iso) return "—";
  try {
    return new Date(iso).toLocaleTimeString([], {
      hour: "2-digit",
      minute: "2-digit",
      second: "2-digit",
    });
  } catch {
    return iso;
  }
}

export function shortHash(h, left = 10, right = 8) {
  if (!h) return "—";
  if (h.length <= left + right + 3) return h;
  return `${h.slice(0, left)}...${h.slice(-right)}`;
}
