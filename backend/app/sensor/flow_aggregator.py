"""Bidirectional network flow aggregator for Device 1 packet capture.

Aggregates deduplicated packets into bidirectional flows whose destination is Device 1,
computes the exact 18 CICIDS2017-compatible features (without inventing missing values),
tracks sliding-window connection frequency and multi-port sweeps, and tags all evidence
strictly as packet-derived or flow-derived.
"""

from __future__ import annotations

import threading
import time
import uuid
from collections import defaultdict, deque
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Deque, Dict, List, Optional, Tuple

from app.sensor.packet_capture import CapturedPacket


@dataclass
class ActiveFlow:
    flow_key: Tuple
    src_ip: str
    dst_ip: str
    src_port: int
    dst_port: int
    protocol: str
    first_ts: float
    last_ts: float
    fwd_timestamps: List[float] = field(default_factory=list)
    all_timestamps: List[float] = field(default_factory=list)
    fwd_packets: int = 0
    bwd_packets: int = 0
    fwd_payload_bytes: int = 0
    bwd_payload_bytes: int = 0
    fwd_total_bytes: int = 0
    bwd_total_bytes: int = 0
    syn_flag_count: int = 0
    ack_flag_count: int = 0
    psh_flag_count: int = 0
    rst_flag_count: int = 0
    fin_flag_count: int = 0
    init_win_bytes_fwd: Optional[int] = None
    last_window_emit_ts: float = 0.0


class BidirectionalFlowAggregator:
    """Aggregates incoming CapturedPackets into CICIDS2017-compatible flow records."""

    def __init__(
        self,
        idle_timeout_sec: float = 1.5,
        active_timeout_sec: float = 4.0,
        port_scan_threshold: int = 6,
        dos_flow_rate_threshold: int = 25,
    ) -> None:
        self._lock = threading.Lock()
        self.idle_timeout_sec = idle_timeout_sec
        self.active_timeout_sec = active_timeout_sec
        self.port_scan_threshold = port_scan_threshold
        self.dos_flow_rate_threshold = dos_flow_rate_threshold

        self._active_flows: Dict[Tuple, ActiveFlow] = {}
        self.total_flows_generated: int = 0

        # Sliding-window history per (src_ip, dst_ip) for connection frequency & multi-port scan detection
        self._src_dst_events: Dict[Tuple[str, str], Deque[Tuple[float, int, int]]] = defaultdict(
            deque
        )

    @staticmethod
    def _canonical_key(pkt: CapturedPacket) -> Tuple:
        ep1 = (pkt.src_ip, pkt.src_port)
        ep2 = (pkt.dst_ip, pkt.dst_port)
        ordered = (ep1, ep2) if ep1 <= ep2 else (ep2, ep1)
        return (ordered[0], ordered[1], pkt.protocol)

    def add_packet(
        self, pkt: CapturedPacket, target_ip: Optional[str] = None
    ) -> List[Dict[str, Any]]:
        """Ingest one packet and return any flows ready to be emitted."""
        emitted: List[Dict[str, Any]] = []
        with self._lock:
            key = self._canonical_key(pkt)
            flow = self._active_flows.get(key)

            if flow is None:
                # Only initiate flows whose destination is Device 1 (when target_ip is set)
                if target_ip and pkt.dst_ip != target_ip:
                    return []
                flow = ActiveFlow(
                    flow_key=key,
                    src_ip=pkt.src_ip,
                    dst_ip=pkt.dst_ip,
                    src_port=pkt.src_port,
                    dst_port=pkt.dst_port,
                    protocol=pkt.protocol,
                    first_ts=pkt.timestamp,
                    last_ts=pkt.timestamp,
                    init_win_bytes_fwd=pkt.tcp_window,
                )
                self._active_flows[key] = flow

            is_fwd = pkt.src_ip == flow.src_ip and pkt.src_port == flow.src_port
            flow.last_ts = max(flow.last_ts, pkt.timestamp)
            flow.all_timestamps.append(pkt.timestamp)

            if is_fwd:
                flow.fwd_packets += 1
                flow.fwd_payload_bytes += pkt.payload_len
                flow.fwd_total_bytes += pkt.total_len
                flow.fwd_timestamps.append(pkt.timestamp)
                if flow.init_win_bytes_fwd is None and pkt.tcp_window is not None:
                    flow.init_win_bytes_fwd = pkt.tcp_window
            else:
                flow.bwd_packets += 1
                flow.bwd_payload_bytes += pkt.payload_len
                flow.bwd_total_bytes += pkt.total_len

            flow.syn_flag_count += pkt.syn_flag
            flow.ack_flag_count += pkt.ack_flag
            flow.psh_flag_count += pkt.psh_flag
            flow.rst_flag_count += pkt.rst_flag
            flow.fin_flag_count += pkt.fin_flag

            # Flush immediately if TCP connection closed cleanly or reset, or active timeout exceeded
            if (pkt.rst_flag or pkt.fin_flag) and (flow.fwd_packets + flow.bwd_packets >= 2):
                self._active_flows.pop(key, None)
                emitted.append(self._finalize_flow(flow))
            elif (pkt.timestamp - flow.first_ts) >= self.active_timeout_sec:
                self._active_flows.pop(key, None)
                emitted.append(self._finalize_flow(flow))

        return emitted

    def flush_expired(self, now: Optional[float] = None) -> List[Dict[str, Any]]:
        """Flush any active flows whose idle timeout has elapsed."""
        ts = now if now is not None else time.time()
        emitted: List[Dict[str, Any]] = []
        with self._lock:
            expired_keys = [
                k
                for k, f in self._active_flows.items()
                if (ts - f.last_ts) >= self.idle_timeout_sec
                or (ts - f.first_ts) >= self.active_timeout_sec
            ]
            for k in expired_keys:
                flow = self._active_flows.pop(k)
                emitted.append(self._finalize_flow(flow))
        return emitted

    def _finalize_flow(self, flow: ActiveFlow) -> Dict[str, Any]:
        self.total_flows_generated += 1

        duration_sec = max(flow.last_ts - flow.first_ts, 0.00001)
        duration_ms = round(duration_sec * 1000.0, 4)

        total_packets = flow.fwd_packets + flow.bwd_packets
        total_payload_bytes = flow.fwd_payload_bytes + flow.bwd_payload_bytes
        total_wire_bytes = flow.fwd_total_bytes + flow.bwd_total_bytes

        fwd_pkt_len_mean = round(
            flow.fwd_payload_bytes / flow.fwd_packets, 2
        ) if flow.fwd_packets > 0 else 0.0
        bwd_pkt_len_mean = round(
            flow.bwd_payload_bytes / flow.bwd_packets, 2
        ) if flow.bwd_packets > 0 else 0.0

        flow_bytes_per_s = round(total_payload_bytes / duration_sec, 2)
        flow_packets_per_s = round(total_packets / duration_sec, 2)
        avg_packet_size = round(total_payload_bytes / max(total_packets, 1), 2)

        all_ts = sorted(flow.all_timestamps)
        if len(all_ts) >= 2:
            iats_us = [(all_ts[i] - all_ts[i - 1]) * 1_000_000.0 for i in range(1, len(all_ts))]
            flow_iat_mean = round(sum(iats_us) / len(iats_us), 2)
        else:
            flow_iat_mean = 0.0

        fwd_ts = sorted(flow.fwd_timestamps)
        if len(fwd_ts) >= 2:
            fwd_iats_us = [(fwd_ts[i] - fwd_ts[i - 1]) * 1_000_000.0 for i in range(1, len(fwd_ts))]
            fwd_iat_mean = round(sum(fwd_iats_us) / len(fwd_iats_us), 2)
        else:
            fwd_iat_mean = 0.0

        # Sliding 15s window for flow-derived frequency and multi-port sweep tracking
        pair = (flow.src_ip, flow.dst_ip)
        hist = self._src_dst_events[pair]
        hist.append((flow.last_ts, flow.dst_port, total_packets))
        cutoff_15s = flow.last_ts - 15.0
        while hist and hist[0][0] < cutoff_15s:
            hist.popleft()

        distinct_ports_15s = len({entry[1] for entry in hist})
        flows_10s = sum(1 for entry in hist if entry[0] >= flow.last_ts - 10.0)
        packets_10s = sum(entry[2] for entry in hist if entry[0] >= flow.last_ts - 10.0)
        conn_frequency = round(flows_10s / 10.0, 2)

        # Flow-derived behavioral indicators (strictly distinct from ML & app logs)
        flow_indicators: List[Dict[str, Any]] = []
        if distinct_ports_15s >= self.port_scan_threshold:
            flow_indicators.append(
                {
                    "category": "PORT SCAN",
                    "reason": (
                        f"Flow aggregation observed {distinct_ports_15s} distinct destination "
                        f"ports probed from {flow.src_ip} within 15s"
                    ),
                    "distinct_ports_15s": distinct_ports_15s,
                }
            )
        if flows_10s >= self.dos_flow_rate_threshold or packets_10s >= 200:
            flow_indicators.append(
                {
                    "category": "DOS",
                    "reason": (
                        f"Flow aggregation observed high-rate burst ({flows_10s} flows, "
                        f"{packets_10s} packets in 10s) from {flow.src_ip} to {flow.dst_ip}:{flow.dst_port}"
                    ),
                    "flows_10s": flows_10s,
                    "packets_10s": packets_10s,
                }
            )

        app_proto = flow.protocol
        if flow.protocol == "TCP":
            if flow.dst_port in (80, 8000, 8001, 8080):
                app_proto = "HTTP"
            elif flow.dst_port == 443:
                app_proto = "HTTPS"
            elif flow.dst_port == 22:
                app_proto = "SSH"
            elif flow.dst_port == 21:
                app_proto = "FTP"

        ts_iso = datetime.fromtimestamp(flow.last_ts, tz=timezone.utc).isoformat()

        return {
            "record_id": f"FLW-{uuid.uuid4().hex[:12].upper()}",
            "timestamp": ts_iso,
            "src_ip": flow.src_ip,
            "dst_ip": flow.dst_ip,
            "dst_asset_name": f"Device-1 ({flow.dst_ip})",
            "dst_asset_criticality": "CRITICAL",
            "src_port": flow.src_port,
            "dst_port": flow.dst_port,
            "protocol": app_proto,
            "packet_count": total_packets,
            "flow_duration": duration_ms,
            "bytes_transferred": total_wire_bytes,
            "connection_frequency": conn_frequency,
            "failed_login_count": 0,  # Packet/flow capture cannot observe auth failures
            "fwd_packets": flow.fwd_packets,
            "bwd_packets": flow.bwd_packets,
            "total_fwd_bytes": float(flow.fwd_payload_bytes),
            "total_bwd_bytes": float(flow.bwd_payload_bytes),
            "fwd_pkt_len_mean": fwd_pkt_len_mean,
            "bwd_pkt_len_mean": bwd_pkt_len_mean,
            "flow_bytes_per_s": flow_bytes_per_s,
            "flow_packets_per_s": flow_packets_per_s,
            "flow_iat_mean": flow_iat_mean,
            "fwd_iat_mean": fwd_iat_mean,
            "syn_flag_count": flow.syn_flag_count,
            "ack_flag_count": flow.ack_flag_count,
            "psh_flag_count": flow.psh_flag_count,
            "rst_flag_count": flow.rst_flag_count,
            "avg_packet_size": avg_packet_size,
            # Keep None for UDP/missing TCP window so SimpleImputer handles it honestly
            "init_win_bytes_fwd": flow.init_win_bytes_fwd,
            "simulated_category": "LIVE_NETWORK",
            "is_simulated": False,
            "evidence_source": "PACKET_CAPTURE",
            "flow_derived_evidence": {
                "distinct_ports_15s": distinct_ports_15s,
                "flows_10s": flows_10s,
                "packets_10s": packets_10s,
                "indicators": flow_indicators,
            },
        }
