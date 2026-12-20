"""Pydantic request and response schemas for CyberShield AI API."""

from __future__ import annotations

from typing import Any, Dict, List, Optional
from pydantic import BaseModel, Field


class SimulatorConfigUpdate(BaseModel):
    interval_seconds: Optional[float] = Field(default=None, ge=1.0, le=15.0)
    attack_probability: Optional[float] = Field(default=None, ge=0.0, le=1.0)
    manual_scenario: Optional[str] = None
    attack_weights: Optional[Dict[str, float]] = None


class ManualGenerateRequest(BaseModel):
    scenario: Optional[str] = None


class InvestigationUpdateRequest(BaseModel):
    analyst_name: str = Field(default="SOC-Analyst", min_length=2, max_length=64)
    status: str = Field(
        ..., pattern="^(NEW|INVESTIGATING|CONTAINED|RESOLVED|FALSE_POSITIVE)$"
    )
    notes: str = Field(..., min_length=2, max_length=1000)


class TamperTestRequest(BaseModel):
    new_severity: Optional[str] = Field(
        default="LOW", pattern="^(CRITICAL|HIGH|MEDIUM|LOW)$"
    )
    new_risk_level: Optional[str] = Field(
        default="LOW", pattern="^(CRITICAL|HIGH|MEDIUM|LOW)$"
    )
    new_description: Optional[str] = None
    analyst_name: str = Field(default="SOC-Auditor", min_length=2, max_length=64)


class SensorStartRequest(BaseModel):
    interface_id: Optional[str] = None
    capture_filter: Optional[str] = Field(default=None, max_length=256)
    port_scan_threshold: Optional[int] = Field(default=None, ge=3, le=100)
    dos_flow_rate_threshold: Optional[int] = Field(default=None, ge=5, le=500)


class ObservedFlowIngestRequest(BaseModel):
    src_ip: str = Field(..., min_length=3, max_length=64)
    dst_ip: str = Field(..., min_length=3, max_length=64)
    src_port: int = Field(..., ge=0, le=65535)
    dst_port: int = Field(..., ge=0, le=65535)
    protocol: str = Field(default="TCP", min_length=2, max_length=24)
    packet_count: int = Field(..., ge=1)
    flow_duration: float = Field(..., gt=0.0)
    bytes_transferred: int = Field(..., ge=0)
    fwd_packets: int = Field(default=1, ge=0)
    bwd_packets: int = Field(default=0, ge=0)
    total_fwd_bytes: float = Field(default=0.0, ge=0.0)
    total_bwd_bytes: float = Field(default=0.0, ge=0.0)
    fwd_pkt_len_mean: float = Field(default=0.0, ge=0.0)
    bwd_pkt_len_mean: float = Field(default=0.0, ge=0.0)
    flow_bytes_per_s: float = Field(default=0.0, ge=0.0)
    flow_packets_per_s: float = Field(default=0.0, ge=0.0)
    flow_iat_mean: float = Field(default=0.0, ge=0.0)
    fwd_iat_mean: float = Field(default=0.0, ge=0.0)
    syn_flag_count: int = Field(default=0, ge=0)
    ack_flag_count: int = Field(default=0, ge=0)
    psh_flag_count: int = Field(default=0, ge=0)
    rst_flag_count: int = Field(default=0, ge=0)
    avg_packet_size: float = Field(default=0.0, ge=0.0)
    init_win_bytes_fwd: Optional[int] = None
    connection_frequency: float = Field(default=1.0, ge=0.0)
    sensor_interface: Optional[str] = None
    evidence_source: str = Field(default="PACKET_CAPTURE", pattern="^(PACKET_CAPTURE|FLOW_AGGREGATION)$")
    flow_derived_evidence: Optional[Dict[str, Any]] = None


class AppSecurityEventRequest(BaseModel):
    attack_category: str = Field(..., pattern="^(BRUTE FORCE|SQL INJECTION|PORT SCAN|DOS)$")
    src_ip: str = Field(..., min_length=3, max_length=64)
    dst_ip: str = Field(..., min_length=3, max_length=64)
    dst_port: int = Field(default=8000, ge=1, le=65535)
    protocol: str = Field(default="HTTP", max_length=24)
    reason: str = Field(..., min_length=4, max_length=1000)
    failed_login_count: int = Field(default=0, ge=0)
    details: Optional[Dict[str, Any]] = None


class LabAuthRequest(BaseModel):
    username: str = Field(..., min_length=1, max_length=64)
    password: str = Field(..., min_length=1, max_length=128)


class LabVulnSearchRequest(BaseModel):
    query: str = Field(default="", max_length=500)


class AttackTestReportRequest(BaseModel):
    test_id: str = Field(..., min_length=3, max_length=64)
    scenario: str = Field(..., pattern="^(PORT SCAN|BRUTE FORCE|SQL INJECTION|DOS|NORMAL)$")
    source_device: str = Field(default="Device-2", max_length=64)
    target_ip: str = Field(..., min_length=3, max_length=64)
    target_port: int = Field(..., ge=1, le=65535)
    status: str = Field(..., pattern="^(RUNNING|COMPLETED|STOPPED|FAILED)$")
    summary: Optional[str] = Field(default=None, max_length=1000)
    metrics: Optional[Dict[str, Any]] = None
