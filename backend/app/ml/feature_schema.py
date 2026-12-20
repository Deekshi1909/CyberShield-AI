"""Shared feature schema and extraction helpers for CICIDS2017 and the live simulator."""

from __future__ import annotations

from typing import Dict, List
import numpy as np
import pandas as pd

CLASS_LABELS: List[str] = [
    "BENIGN",
    "PORT SCAN",
    "BRUTE FORCE",
    "SQL INJECTION",
    "DOS",
]

FEATURE_COLUMNS: List[str] = [
    "Destination Port",
    "Flow Duration",
    "Total Fwd Packets",
    "Total Backward Packets",
    "Total Length of Fwd Packets",
    "Total Length of Bwd Packets",
    "Fwd Packet Length Mean",
    "Bwd Packet Length Mean",
    "Flow Bytes/s",
    "Flow Packets/s",
    "Flow IAT Mean",
    "Fwd IAT Mean",
    "SYN Flag Count",
    "ACK Flag Count",
    "PSH Flag Count",
    "RST Flag Count",
    "Average Packet Size",
    "Init_Win_bytes_forward",
]

FEATURE_DISPLAY_NAMES: Dict[str, str] = {
    "Destination Port": "Destination Port",
    "Flow Duration": "Flow Duration (us)",
    "Total Fwd Packets": "Forward Packet Count",
    "Total Backward Packets": "Backward Packet Count",
    "Total Length of Fwd Packets": "Forward Bytes Total",
    "Total Length of Bwd Packets": "Backward Bytes Total",
    "Fwd Packet Length Mean": "Mean Forward Packet Size",
    "Bwd Packet Length Mean": "Mean Backward Packet Size",
    "Flow Bytes/s": "Flow Throughput (Bytes/s)",
    "Flow Packets/s": "Packet Rate (Pkts/s)",
    "Flow IAT Mean": "Mean Inter-Arrival Time (us)",
    "Fwd IAT Mean": "Forward Inter-Arrival Time (us)",
    "SYN Flag Count": "TCP SYN Flags",
    "ACK Flag Count": "TCP ACK Flags",
    "PSH Flag Count": "TCP PSH Flags",
    "RST Flag Count": "TCP RST Flags",
    "Average Packet Size": "Average Packet Size",
    "Init_Win_bytes_forward": "Initial TCP Window (Fwd)",
}


def extract_features_from_record(record: Dict) -> pd.DataFrame:
    """Convert a live or simulated network flow record into a single-row CICIDS2017-aligned DataFrame."""
    flow_duration_us = float(record.get("flow_duration", 1.0)) * 1000.0
    init_win = record.get("init_win_bytes_fwd")
    row = {
        "Destination Port": float(record.get("dst_port", 0)),
        "Flow Duration": flow_duration_us,
        "Total Fwd Packets": float(record.get("fwd_packets", record.get("packet_count", 1))),
        "Total Backward Packets": float(record.get("bwd_packets", 0)),
        "Total Length of Fwd Packets": float(
            record.get("total_fwd_bytes", record.get("bytes_transferred", 0))
        ),
        "Total Length of Bwd Packets": float(record.get("total_bwd_bytes", 0)),
        "Fwd Packet Length Mean": float(record.get("fwd_pkt_len_mean", record.get("avg_packet_size", 0))),
        "Bwd Packet Length Mean": float(record.get("bwd_pkt_len_mean", 0)),
        "Flow Bytes/s": float(record.get("flow_bytes_per_s", 0)),
        "Flow Packets/s": float(record.get("flow_packets_per_s", 0)),
        "Flow IAT Mean": float(record.get("flow_iat_mean", flow_duration_us)),
        "Fwd IAT Mean": float(record.get("fwd_iat_mean", flow_duration_us)),
        "SYN Flag Count": float(record.get("syn_flag_count", 0)),
        "ACK Flag Count": float(record.get("ack_flag_count", 0)),
        "PSH Flag Count": float(record.get("psh_flag_count", 0)),
        "RST Flag Count": float(record.get("rst_flag_count", 0)),
        "Average Packet Size": float(record.get("avg_packet_size", 0)),
        "Init_Win_bytes_forward": float(init_win) if init_win is not None else np.nan,
    }
    df = pd.DataFrame([row], columns=FEATURE_COLUMNS)
    return df.replace([np.inf, -np.inf], np.nan)
