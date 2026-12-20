"""PostgreSQL ORM models for all 6 required CyberShield AI tables."""

from __future__ import annotations

from datetime import datetime, timezone
from sqlalchemy import (
    Boolean,
    Column,
    DateTime,
    Float,
    ForeignKey,
    Integer,
    JSON,
    String,
    Text,
)
from sqlalchemy.orm import relationship

from app.database.db import Base


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


class NetworkTrafficRecord(Base):
    __tablename__ = "network_traffic_records"

    id = Column(Integer, primary_key=True, index=True)
    record_id = Column(String(64), unique=True, index=True, nullable=False)
    timestamp = Column(DateTime(timezone=True), default=utcnow, index=True, nullable=False)
    src_ip = Column(String(64), index=True, nullable=False)
    dst_ip = Column(String(64), index=True, nullable=False)
    dst_asset_name = Column(String(128), nullable=False)
    src_port = Column(Integer, nullable=False)
    dst_port = Column(Integer, nullable=False)
    protocol = Column(String(24), nullable=False)
    packet_count = Column(Integer, nullable=False)
    flow_duration = Column(Float, nullable=False)
    bytes_transferred = Column(Integer, nullable=False)
    connection_frequency = Column(Float, nullable=False)
    failed_login_count = Column(Integer, nullable=False, default=0)
    simulated_category = Column(String(48), nullable=False)
    predicted_category = Column(String(48), index=True, nullable=False)
    confidence_score = Column(Float, nullable=False)
    xgb_prediction = Column(String(48), nullable=True)
    xgb_confidence = Column(Float, nullable=True)
    is_attack = Column(Boolean, default=False, index=True, nullable=False)
    is_simulated = Column(Boolean, default=True, nullable=False)
    evidence_source = Column(String(32), default="SIMULATION", index=True, nullable=False)
    sensor_interface = Column(String(128), nullable=True)
    evidence_details = Column(JSON, nullable=True)
    raw_features = Column(JSON, nullable=False)


class ThreatCorrelationRecord(Base):
    __tablename__ = "threat_correlations"

    id = Column(Integer, primary_key=True, index=True)
    correlation_group_id = Column(String(64), unique=True, index=True, nullable=False)
    sequence_title = Column(String(256), nullable=False)
    primary_src_ip = Column(String(64), index=True, nullable=False)
    target_dst_ip = Column(String(64), index=True, nullable=False)
    target_asset_name = Column(String(128), nullable=False)
    attack_stages = Column(JSON, nullable=False)
    correlation_reasons = Column(JSON, nullable=False)
    analyst_caution = Column(Text, nullable=False)
    alert_count = Column(Integer, default=1, nullable=False)
    highest_risk_level = Column(String(24), default="LOW", nullable=False)
    highest_risk_score = Column(Float, default=0.0, nullable=False)
    first_seen = Column(DateTime(timezone=True), default=utcnow, nullable=False)
    last_seen = Column(DateTime(timezone=True), default=utcnow, nullable=False)

    alerts = relationship("SecurityAlert", back_populates="correlation_group")


class SecurityAlert(Base):
    __tablename__ = "security_alerts"

    id = Column(Integer, primary_key=True, index=True)
    alert_id = Column(String(64), unique=True, index=True, nullable=False)
    traffic_record_id = Column(String(64), index=True, nullable=False)
    timestamp_iso = Column(String(64), nullable=False)
    created_at = Column(DateTime(timezone=True), default=utcnow, index=True, nullable=False)

    attack_category = Column(String(48), index=True, nullable=False)
    src_ip = Column(String(64), index=True, nullable=False)
    src_port = Column(Integer, nullable=False)
    dst_ip = Column(String(64), index=True, nullable=False)
    dst_port = Column(Integer, nullable=False)
    dst_asset_name = Column(String(128), nullable=False)
    dst_asset_criticality = Column(String(24), nullable=False)
    protocol = Column(String(24), nullable=False)

    # Kept strictly separate from final risk_score
    confidence_score = Column(Float, nullable=False)
    risk_score = Column(Float, nullable=False)
    risk_level = Column(String(24), index=True, nullable=False)
    severity = Column(String(24), nullable=False)
    description = Column(Text, nullable=False)

    investigation_status = Column(String(32), default="NEW", nullable=False)
    evidence_source = Column(String(32), default="SIMULATION", index=True, nullable=False)
    evidence_details = Column(JSON, nullable=True)
    correlation_group_id = Column(
        String(64), ForeignKey("threat_correlations.correlation_group_id"), nullable=True
    )

    # Canonical SHA-256 hash computed at alert creation
    original_sha256_hash = Column(String(64), nullable=False)
    last_integrity_status = Column(String(24), default="PENDING", nullable=False)
    last_verified_at = Column(DateTime(timezone=True), nullable=True)

    correlation_group = relationship("ThreatCorrelationRecord", back_populates="alerts")
    explanation = relationship(
        "AlertExplanation", back_populates="alert", uselist=False, cascade="all, delete-orphan"
    )
    investigations = relationship(
        "AnalystInvestigation", back_populates="alert", cascade="all, delete-orphan"
    )
    blockchain_txs = relationship(
        "BlockchainTransactionRecord", back_populates="alert", cascade="all, delete-orphan"
    )


class AlertExplanation(Base):
    __tablename__ = "alert_explanations"

    id = Column(Integer, primary_key=True, index=True)
    alert_id = Column(
        String(64), ForeignKey("security_alerts.alert_id"), unique=True, nullable=False
    )
    explainer_type = Column(String(128), nullable=False)
    predicted_label = Column(String(48), nullable=False)
    confidence = Column(Float, nullable=False)
    base_value = Column(Float, nullable=False)
    summary = Column(Text, nullable=False)
    top_features = Column(JSON, nullable=False)
    positive_factors = Column(JSON, nullable=False)
    negative_factors = Column(JSON, nullable=False)
    risk_breakdown = Column(JSON, nullable=False)
    created_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)

    alert = relationship("SecurityAlert", back_populates="explanation")


class AnalystInvestigation(Base):
    __tablename__ = "analyst_investigations"

    id = Column(Integer, primary_key=True, index=True)
    alert_id = Column(String(64), ForeignKey("security_alerts.alert_id"), index=True, nullable=False)
    analyst_name = Column(String(64), default="SOC-Analyst", nullable=False)
    action = Column(String(64), nullable=False)
    previous_status = Column(String(32), nullable=True)
    new_status = Column(String(32), nullable=True)
    notes = Column(Text, nullable=False)
    created_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)

    alert = relationship("SecurityAlert", back_populates="investigations")


class BlockchainTransactionRecord(Base):
    __tablename__ = "blockchain_transactions"

    id = Column(Integer, primary_key=True, index=True)
    alert_id = Column(String(64), ForeignKey("security_alerts.alert_id"), index=True, nullable=False)
    alert_sha256_hash = Column(String(64), nullable=False)
    contract_address = Column(String(64), nullable=True)
    tx_hash = Column(String(128), index=True, nullable=True)
    block_number = Column(Integer, nullable=True)
    gas_used = Column(Integer, nullable=True)
    network_chain_id = Column(Integer, nullable=True)
    tx_status = Column(String(32), default="PENDING", nullable=False)
    error_message = Column(Text, nullable=True)
    recorded_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)

    alert = relationship("SecurityAlert", back_populates="blockchain_txs")


class AttackTestRun(Base):
    """Stores Device 2 controlled lab attack test execution metadata separately from live sensor detections."""

    __tablename__ = "attack_test_runs"

    id = Column(Integer, primary_key=True, index=True)
    test_id = Column(String(64), unique=True, index=True, nullable=False)
    scenario = Column(String(48), index=True, nullable=False)
    source_device = Column(String(64), default="Device-2", nullable=False)
    target_ip = Column(String(64), nullable=False)
    target_port = Column(Integer, nullable=False)
    status = Column(String(32), default="RUNNING", nullable=False)
    summary = Column(Text, nullable=True)
    metrics = Column(JSON, nullable=True)
    started_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)
    completed_at = Column(DateTime(timezone=True), nullable=True)
