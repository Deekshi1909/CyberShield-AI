"""Network Traffic Simulator for CyberShield AI.

Generates synthetic, safe local network flow records across five traffic categories:
BENIGN, PORT SCAN, BRUTE FORCE, SQL INJECTION, and DOS.
Calibrated to empirical CICIDS2017 flow distributions so the trained Random Forest
and XGBoost models detect realistic simulated flows accurately without hardcoded labels.
"""

from __future__ import annotations

import random
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Dict, List, Optional


TRAFFIC_CATEGORIES = ("BENIGN", "PORT SCAN", "BRUTE FORCE", "SQL INJECTION", "DOS")
ATTACK_CATEGORIES = ("PORT SCAN", "BRUTE FORCE", "SQL INJECTION", "DOS")

INTERNAL_ASSETS: List[Dict[str, str]] = [
    {"ip": "10.0.1.10", "name": "Web-Gateway-01", "criticality": "HIGH"},
    {"ip": "10.0.1.25", "name": "Auth-IAM-Core", "criticality": "CRITICAL"},
    {"ip": "10.0.2.15", "name": "Customer-DB-Prod", "criticality": "CRITICAL"},
    {"ip": "10.0.2.40", "name": "API-Payments-01", "criticality": "CRITICAL"},
    {"ip": "10.0.3.12", "name": "Internal-Fileshare", "criticality": "MEDIUM"},
    {"ip": "10.0.4.50", "name": "Dev-Staging-App", "criticality": "LOW"},
]

BENIGN_CLIENT_IPS = [
    "192.168.10.14",
    "192.168.10.22",
    "192.168.10.35",
    "192.168.10.48",
    "192.168.11.19",
    "192.168.11.77",
    "172.16.5.12",
    "172.16.5.88",
]

SUSPICIOUS_EXTERNAL_IPS = [
    "45.155.205.91",
    "185.220.101.42",
    "91.240.118.172",
    "194.26.135.84",
    "103.149.86.201",
    "162.247.74.27",
]


@dataclass
class SimulatorConfig:
    is_running: bool = False
    interval_seconds: float = 3.0
    attack_probability: float = 0.35
    manual_scenario: Optional[str] = None
    attack_weights: Dict[str, float] = field(
        default_factory=lambda: {
            "PORT SCAN": 0.28,
            "BRUTE FORCE": 0.25,
            "SQL INJECTION": 0.22,
            "DOS": 0.25,
        }
    )


class NetworkTrafficSimulator:
    """Stateful synthetic network flow generator with configurable distributions."""

    def __init__(self, seed: Optional[int] = None) -> None:
        self._rng = random.Random(seed)
        self.config = SimulatorConfig()
        self._active_campaigns: List[Dict] = []

    def update_config(
        self,
        interval_seconds: Optional[float] = None,
        attack_probability: Optional[float] = None,
        manual_scenario: Optional[str] = "__UNCHANGED__",
        attack_weights: Optional[Dict[str, float]] = None,
    ) -> Dict:
        if interval_seconds is not None:
            self.config.interval_seconds = max(1.0, min(15.0, float(interval_seconds)))
        if attack_probability is not None:
            self.config.attack_probability = max(0.0, min(1.0, float(attack_probability)))
        if manual_scenario != "__UNCHANGED__":
            if manual_scenario is None or manual_scenario == "" or manual_scenario == "AUTO":
                self.config.manual_scenario = None
            elif manual_scenario in TRAFFIC_CATEGORIES:
                self.config.manual_scenario = manual_scenario
            else:
                raise ValueError(f"Unsupported scenario: {manual_scenario}")
        if attack_weights:
            cleaned = {
                k: max(0.0, float(attack_weights.get(k, 0.25)))
                for k in ATTACK_CATEGORIES
            }
            if sum(cleaned.values()) > 0:
                self.config.attack_weights = cleaned
        return self.get_status()

    def start(self) -> Dict:
        self.config.is_running = True
        return self.get_status()

    def stop(self) -> Dict:
        self.config.is_running = False
        return self.get_status()

    def get_status(self) -> Dict:
        return {
            "is_running": self.config.is_running,
            "interval_seconds": self.config.interval_seconds,
            "attack_probability": self.config.attack_probability,
            "manual_scenario": self.config.manual_scenario,
            "attack_weights": dict(self.config.attack_weights),
            "mode": "SIMULATION",
        }

    def _pick_category(self, forced_scenario: Optional[str] = None) -> str:
        if forced_scenario and forced_scenario in TRAFFIC_CATEGORIES:
            return forced_scenario
        if self.config.manual_scenario:
            return self.config.manual_scenario
        if self._rng.random() >= self.config.attack_probability:
            return "BENIGN"
        weights = [self.config.attack_weights.get(cat, 0.25) for cat in ATTACK_CATEGORIES]
        return self._rng.choices(ATTACK_CATEGORIES, weights=weights, k=1)[0]

    def _pick_attack_context(self, category: str) -> tuple[str, Dict[str, str]]:
        if self._active_campaigns and self._rng.random() < 0.55:
            campaign = self._rng.choice(self._active_campaigns)
            campaign["hits"] += 1
            if campaign["hits"] > 6:
                self._active_campaigns.remove(campaign)
            return campaign["src_ip"], campaign["asset"]

        src_ip = self._rng.choice(SUSPICIOUS_EXTERNAL_IPS)
        if category == "SQL INJECTION":
            asset = self._rng.choice(
                [a for a in INTERNAL_ASSETS if a["ip"] in ("10.0.1.10", "10.0.2.15", "10.0.2.40")]
            )
        elif category == "BRUTE FORCE":
            asset = self._rng.choice(
                [a for a in INTERNAL_ASSETS if a["ip"] in ("10.0.1.25", "10.0.3.12", "10.0.1.10")]
            )
        else:
            asset = self._rng.choice(INTERNAL_ASSETS)

        if len(self._active_campaigns) < 4:
            self._active_campaigns.append({"src_ip": src_ip, "asset": asset, "hits": 1})
        return src_ip, asset

    def generate_record(self, forced_scenario: Optional[str] = None) -> Dict:
        """Generate a single synthetic network flow record aligned with CICIDS2017 feature space."""
        category = self._pick_category(forced_scenario=forced_scenario)
        now = datetime.now(timezone.utc)

        if category == "BENIGN":
            src_ip = self._rng.choice(BENIGN_CLIENT_IPS)
            asset = self._rng.choice(INTERNAL_ASSETS)
            dst_port = self._rng.choice([53, 80, 443])
            protocol = "UDP" if dst_port == 53 else ("HTTPS" if dst_port == 443 else "HTTP")
            fwd_packets = self._rng.randint(1, 5)
            bwd_packets = self._rng.randint(1, 5)
            fwd_pkt_len_mean = round(self._rng.uniform(32.0, 68.0), 2)
            bwd_pkt_len_mean = round(self._rng.uniform(65.0, 140.0), 2)
            flow_duration_ms = round(self._rng.uniform(22.0, 95.0), 3)
            syn_flags = 0
            ack_flags = self._rng.choice([0, 0, 1])
            psh_flags = 0
            rst_flags = 0
            connection_frequency = round(self._rng.uniform(0.5, 4.5), 2)
            failed_login_count = 0
            init_win_bytes_fwd = self._rng.choice([251, 256, 260, -1])
            fwd_iat_mean_us = round(self._rng.uniform(3.0, 180.0), 2)
            flow_iat_mean_us = round((flow_duration_ms * 1000.0) / max(fwd_packets + bwd_packets - 1, 1), 2)
            avg_packet_size = round(self._rng.uniform(60.0, 115.0), 2)

        elif category == "PORT SCAN":
            src_ip, asset = self._pick_attack_context(category)
            dst_port = self._rng.choice([1025, 1433, 2121, 3211, 3306, 3389, 5432, 8080, 8443])
            protocol = "TCP"
            fwd_packets = 1
            bwd_packets = 1
            fwd_pkt_len_mean = round(self._rng.uniform(0.0, 4.0), 2)
            bwd_pkt_len_mean = round(self._rng.uniform(4.0, 8.0), 2)
            flow_duration_ms = round(self._rng.uniform(0.025, 0.085), 4)
            syn_flags = 0
            ack_flags = 0
            psh_flags = 1
            rst_flags = 0
            connection_frequency = round(self._rng.uniform(65.0, 220.0), 2)
            failed_login_count = 0
            init_win_bytes_fwd = self._rng.choice([1024, 1024, 2048])
            fwd_iat_mean_us = 0.0
            flow_iat_mean_us = round(flow_duration_ms * 1000.0, 2)
            avg_packet_size = round(self._rng.uniform(3.0, 8.0), 2)

        elif category == "BRUTE FORCE":
            src_ip, asset = self._pick_attack_context(category)
            dst_port = 21
            protocol = "FTP"
            fwd_packets = self._rng.randint(8, 11)
            bwd_packets = self._rng.randint(13, 17)
            fwd_pkt_len_mean = round(self._rng.uniform(11.0, 14.0), 2)
            bwd_pkt_len_mean = round(self._rng.uniform(11.5, 14.5), 2)
            flow_duration_ms = round(self._rng.uniform(8200.0, 9900.0), 2)
            syn_flags = 0
            ack_flags = 0
            psh_flags = 1
            rst_flags = 0
            connection_frequency = round(self._rng.uniform(16.0, 58.0), 2)
            failed_login_count = self._rng.randint(10, 48)
            init_win_bytes_fwd = 29200
            flow_iat_mean_us = round(self._rng.uniform(360000.0, 450000.0), 2)
            fwd_iat_mean_us = round(self._rng.uniform(700000.0, 860000.0), 2)
            avg_packet_size = round(self._rng.uniform(11.5, 14.0), 2)

        elif category == "SQL INJECTION":
            src_ip, asset = self._pick_attack_context(category)
            dst_port = 80
            protocol = "HTTP"
            fwd_packets = self._rng.randint(3, 5)
            bwd_packets = self._rng.randint(3, 4)
            fwd_pkt_len_mean = round(self._rng.uniform(102.0, 128.0), 2)
            bwd_pkt_len_mean = round(self._rng.uniform(125.0, 175.0), 2)
            flow_duration_ms = round(self._rng.uniform(4900.0, 5400.0), 2)
            syn_flags = 0
            ack_flags = 0
            psh_flags = 1
            rst_flags = 0
            connection_frequency = round(self._rng.uniform(6.0, 24.0), 2)
            failed_login_count = self._rng.randint(0, 2)
            init_win_bytes_fwd = 29200
            flow_iat_mean_us = round(self._rng.uniform(520000.0, 680000.0), 2)
            fwd_iat_mean_us = round(self._rng.uniform(1200.0, 2600.0), 2)
            avg_packet_size = round(self._rng.uniform(124.0, 152.0), 2)

        else:  # DOS
            src_ip, asset = self._pick_attack_context(category)
            dst_port = 80
            protocol = "HTTP"
            fwd_packets = self._rng.randint(3, 4)
            bwd_packets = self._rng.randint(4, 6)
            fwd_pkt_len_mean = round(self._rng.uniform(7.5, 11.0), 2)
            bwd_pkt_len_mean = round(self._rng.uniform(1900.0, 2900.0), 2)
            flow_duration_ms = round(self._rng.uniform(950.0, 1350.0), 2)
            syn_flags = 0
            ack_flags = 0
            psh_flags = 1
            rst_flags = 0
            connection_frequency = round(self._rng.uniform(180.0, 880.0), 2)
            failed_login_count = 0
            init_win_bytes_fwd = 8192
            flow_iat_mean_us = round(self._rng.uniform(125000.0, 210000.0), 2)
            fwd_iat_mean_us = round(self._rng.uniform(2500.0, 12000.0), 2)
            avg_packet_size = round(self._rng.uniform(1250.0, 1680.0), 2)

        total_fwd_bytes = round(fwd_packets * fwd_pkt_len_mean, 2)
        total_bwd_bytes = round(bwd_packets * bwd_pkt_len_mean, 2)
        total_packets = fwd_packets + bwd_packets
        total_bytes = max(1, int(round(total_fwd_bytes + total_bwd_bytes)))
        duration_sec = max(flow_duration_ms / 1000.0, 0.00001)
        flow_bytes_per_s = round(total_bytes / duration_sec, 2)
        flow_packets_per_s = round(total_packets / duration_sec, 2)

        return {
            "record_id": f"REC-{uuid.uuid4().hex[:12].upper()}",
            "timestamp": now.isoformat(),
            "src_ip": src_ip,
            "dst_ip": asset["ip"],
            "dst_asset_name": asset["name"],
            "dst_asset_criticality": asset["criticality"],
            "src_port": self._rng.randint(1024, 65535),
            "dst_port": dst_port,
            "protocol": protocol,
            "packet_count": total_packets,
            "flow_duration": flow_duration_ms,
            "bytes_transferred": total_bytes,
            "connection_frequency": connection_frequency,
            "failed_login_count": failed_login_count,
            "fwd_packets": fwd_packets,
            "bwd_packets": bwd_packets,
            "total_fwd_bytes": total_fwd_bytes,
            "total_bwd_bytes": total_bwd_bytes,
            "fwd_pkt_len_mean": fwd_pkt_len_mean,
            "bwd_pkt_len_mean": bwd_pkt_len_mean,
            "flow_bytes_per_s": flow_bytes_per_s,
            "flow_packets_per_s": flow_packets_per_s,
            "flow_iat_mean": flow_iat_mean_us,
            "fwd_iat_mean": fwd_iat_mean_us,
            "syn_flag_count": syn_flags,
            "ack_flag_count": ack_flags,
            "psh_flag_count": psh_flags,
            "rst_flag_count": rst_flags,
            "avg_packet_size": avg_packet_size,
            "init_win_bytes_fwd": init_win_bytes_fwd,
            "simulated_category": category,
            "is_simulated": True,
        }


simulator = NetworkTrafficSimulator()
