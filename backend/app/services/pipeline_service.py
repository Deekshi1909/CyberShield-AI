"""End-to-end CyberShield AI detection, SHAP, correlation, DB, and blockchain pipeline."""

from __future__ import annotations

import asyncio
import logging
import queue
import uuid
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from sqlalchemy import desc, func
from sqlalchemy.orm import Session

from app.blockchain.audit_service import blockchain_service, compute_alert_sha256
from app.correlation.correlator import correlate_alert, parse_iso_dt
from app.database.db import SessionLocal
from app.database.models import (
    AlertExplanation,
    AnalystInvestigation,
    BlockchainTransactionRecord,
    NetworkTrafficRecord,
    SecurityAlert,
    ThreatCorrelationRecord,
)
from app.explainability.shap_explainer import shap_service
from app.ml.detector import detector
from app.sensor.flow_aggregator import BidirectionalFlowAggregator
from app.sensor.packet_capture import CapturedPacket, NetworkPacketSensor
from app.services.ws_manager import ws_manager
from app.simulator.traffic_simulator import simulator

logger = logging.getLogger("cybershield.pipeline")


def serialize_traffic(rec: NetworkTrafficRecord) -> Dict[str, Any]:
    return {
        "id": rec.id,
        "record_id": rec.record_id,
        "timestamp": rec.timestamp.isoformat() if rec.timestamp else None,
        "src_ip": rec.src_ip,
        "dst_ip": rec.dst_ip,
        "dst_asset_name": rec.dst_asset_name,
        "src_port": rec.src_port,
        "dst_port": rec.dst_port,
        "protocol": rec.protocol,
        "packet_count": rec.packet_count,
        "flow_duration": rec.flow_duration,
        "bytes_transferred": rec.bytes_transferred,
        "connection_frequency": rec.connection_frequency,
        "failed_login_count": rec.failed_login_count,
        "simulated_category": rec.simulated_category,
        "predicted_category": rec.predicted_category,
        "confidence_score": rec.confidence_score,
        "xgb_prediction": rec.xgb_prediction,
        "xgb_confidence": rec.xgb_confidence,
        "is_attack": rec.is_attack,
        "is_simulated": rec.is_simulated,
        "evidence_source": rec.evidence_source,
        "sensor_interface": rec.sensor_interface,
        "evidence_details": rec.evidence_details,
    }


def serialize_alert(alert: SecurityAlert, include_relations: bool = True) -> Dict[str, Any]:
    latest_tx = None
    if alert.blockchain_txs:
        latest_tx = sorted(alert.blockchain_txs, key=lambda t: t.id, reverse=True)[0]

    data: Dict[str, Any] = {
        "id": alert.id,
        "alert_id": alert.alert_id,
        "traffic_record_id": alert.traffic_record_id,
        "timestamp": alert.timestamp_iso,
        "created_at": alert.created_at.isoformat() if alert.created_at else alert.timestamp_iso,
        "attack_category": alert.attack_category,
        "src_ip": alert.src_ip,
        "src_port": alert.src_port,
        "dst_ip": alert.dst_ip,
        "dst_port": alert.dst_port,
        "dst_asset_name": alert.dst_asset_name,
        "dst_asset_criticality": alert.dst_asset_criticality,
        "protocol": alert.protocol,
        "confidence_score": alert.confidence_score,
        "risk_score": alert.risk_score,
        "risk_level": alert.risk_level,
        "severity": alert.severity,
        "description": alert.description,
        "investigation_status": alert.investigation_status,
        "evidence_source": alert.evidence_source,
        "evidence_details": alert.evidence_details,
        "correlation_group_id": alert.correlation_group_id,
        "original_sha256_hash": alert.original_sha256_hash,
        "last_integrity_status": alert.last_integrity_status,
        "last_verified_at": alert.last_verified_at.isoformat() if alert.last_verified_at else None,
        "blockchain": {
            "tx_hash": latest_tx.tx_hash if latest_tx else None,
            "block_number": latest_tx.block_number if latest_tx else None,
            "gas_used": latest_tx.gas_used if latest_tx else None,
            "tx_status": latest_tx.tx_status if latest_tx else "PENDING",
            "contract_address": latest_tx.contract_address if latest_tx else None,
            "error_message": latest_tx.error_message if latest_tx else None,
        },
    }

    if include_relations and alert.explanation:
        data["explanation"] = {
            "explainer_type": alert.explanation.explainer_type,
            "predicted_label": alert.explanation.predicted_label,
            "confidence": alert.explanation.confidence,
            "base_value": alert.explanation.base_value,
            "summary": alert.explanation.summary,
            "top_features": alert.explanation.top_features,
            "positive_factors": alert.explanation.positive_factors,
            "negative_factors": alert.explanation.negative_factors,
            "risk_breakdown": alert.explanation.risk_breakdown,
        }

    if include_relations and alert.investigations:
        data["investigations"] = [
            {
                "id": inv.id,
                "analyst_name": inv.analyst_name,
                "action": inv.action,
                "previous_status": inv.previous_status,
                "new_status": inv.new_status,
                "notes": inv.notes,
                "created_at": inv.created_at.isoformat() if inv.created_at else None,
            }
            for inv in sorted(alert.investigations, key=lambda i: i.id, reverse=True)
        ]

    return data


def compute_dashboard_summary(db: Session) -> Dict[str, Any]:
    total_records = db.query(func.count(NetworkTrafficRecord.id)).scalar() or 0
    total_attacks = (
        db.query(func.count(NetworkTrafficRecord.id))
        .filter(NetworkTrafficRecord.is_attack.is_(True))
        .scalar()
        or 0
    )
    live_network_records = (
        db.query(func.count(NetworkTrafficRecord.id))
        .filter(NetworkTrafficRecord.is_simulated.is_(False))
        .scalar()
        or 0
    )
    normal_traffic = total_records - total_attacks
    total_alerts = db.query(func.count(SecurityAlert.id)).scalar() or 0
    critical_alerts = (
        db.query(func.count(SecurityAlert.id))
        .filter(SecurityAlert.risk_level == "CRITICAL")
        .scalar()
        or 0
    )
    high_alerts = (
        db.query(func.count(SecurityAlert.id))
        .filter(SecurityAlert.risk_level == "HIGH")
        .scalar()
        or 0
    )

    verified_count = (
        db.query(func.count(SecurityAlert.id))
        .filter(SecurityAlert.last_integrity_status == "VERIFIED")
        .scalar()
        or 0
    )
    tampered_count = (
        db.query(func.count(SecurityAlert.id))
        .filter(SecurityAlert.last_integrity_status == "TAMPERED")
        .scalar()
        or 0
    )
    pending_count = (
        db.query(func.count(SecurityAlert.id))
        .filter(SecurityAlert.last_integrity_status.in_(["PENDING", "ERROR"]))
        .scalar()
        or 0
    )

    cat_rows = (
        db.query(SecurityAlert.attack_category, func.count(SecurityAlert.id))
        .group_by(SecurityAlert.attack_category)
        .all()
    )
    severity_rows = (
        db.query(SecurityAlert.risk_level, func.count(SecurityAlert.id))
        .group_by(SecurityAlert.risk_level)
        .all()
    )
    evidence_rows = (
        db.query(SecurityAlert.evidence_source, func.count(SecurityAlert.id))
        .group_by(SecurityAlert.evidence_source)
        .all()
    )

    simulated_benign_total = (
        db.query(func.count(NetworkTrafficRecord.id))
        .filter(NetworkTrafficRecord.simulated_category == "BENIGN")
        .scalar()
        or 0
    )
    simulated_benign_fp = (
        db.query(func.count(NetworkTrafficRecord.id))
        .filter(
            NetworkTrafficRecord.simulated_category == "BENIGN",
            NetworkTrafficRecord.is_attack.is_(True),
        )
        .scalar()
        or 0
    )
    live_fpr = (
        round(simulated_benign_fp / simulated_benign_total, 4)
        if simulated_benign_total > 0
        else 0.0
    )

    return {
        "total_records": total_records,
        "live_network_records": live_network_records,
        "total_attacks": total_attacks,
        "normal_traffic": normal_traffic,
        "total_alerts": total_alerts,
        "critical_alerts": critical_alerts,
        "high_alerts": high_alerts,
        "blockchain_stats": {
            "verified": verified_count,
            "tampered": tampered_count,
            "pending_or_error": pending_count,
        },
        "attacks_by_category": {cat: cnt for cat, cnt in cat_rows},
        "severity_distribution": {lvl: cnt for lvl, cnt in severity_rows},
        "alerts_by_evidence_source": {src: cnt for src, cnt in evidence_rows},
        "live_false_positive_count": simulated_benign_fp,
        "live_false_positive_rate": live_fpr,
    }


def _persist_alert_and_audit(
    db: Session,
    *,
    traffic_record_id: str,
    timestamp_iso: str,
    attack_category: str,
    src_ip: str,
    src_port: int,
    dst_ip: str,
    dst_port: int,
    dst_asset_name: str,
    dst_asset_criticality: str,
    protocol: str,
    confidence_score: float,
    description: str,
    shap_result: Dict[str, Any],
    evidence_source: str,
    evidence_details: Dict[str, Any],
) -> Optional[Dict[str, Any]]:
    """Shared persistence: correlation, risk scoring, PostgreSQL, SHA-256, Ethereum audit."""
    existing = (
        db.query(SecurityAlert)
        .filter(SecurityAlert.traffic_record_id == traffic_record_id)
        .first()
    )
    if existing is not None:
        return None

    recent_rows = (
        db.query(SecurityAlert)
        .order_by(desc(SecurityAlert.created_at))
        .limit(40)
        .all()
    )
    recent_dicts = [
        {
            "alert_id": r.alert_id,
            "timestamp": r.timestamp_iso,
            "src_ip": r.src_ip,
            "dst_ip": r.dst_ip,
            "attack_category": r.attack_category,
            "correlation_group_id": r.correlation_group_id,
        }
        for r in recent_rows
    ]

    alert_id = f"ALT-{datetime.now(timezone.utc).strftime('%Y%m%d')}-{uuid.uuid4().hex[:8].upper()}"
    draft_alert = {
        "alert_id": alert_id,
        "timestamp": timestamp_iso,
        "src_ip": src_ip,
        "dst_ip": dst_ip,
        "dst_asset_name": dst_asset_name,
        "dst_asset_criticality": dst_asset_criticality,
        "attack_category": attack_category,
        "confidence_score": confidence_score,
    }
    corr = correlate_alert(draft_alert, recent_dicts)

    corr_row = (
        db.query(ThreatCorrelationRecord)
        .filter(ThreatCorrelationRecord.correlation_group_id == corr["correlation_group_id"])
        .first()
    )
    now_dt = parse_iso_dt(timestamp_iso)
    if corr_row is None:
        corr_row = ThreatCorrelationRecord(
            correlation_group_id=corr["correlation_group_id"],
            sequence_title=corr["sequence_title"],
            primary_src_ip=src_ip,
            target_dst_ip=dst_ip,
            target_asset_name=dst_asset_name,
            attack_stages=corr["attack_stages"],
            correlation_reasons=corr["correlation_reasons"],
            analyst_caution=corr["analyst_caution"],
            alert_count=1,
            highest_risk_level=corr["risk_level"],
            highest_risk_score=corr["risk_score"],
            first_seen=now_dt,
            last_seen=now_dt,
        )
        db.add(corr_row)
    else:
        corr_row.sequence_title = corr["sequence_title"]
        corr_row.attack_stages = corr["attack_stages"]
        corr_row.correlation_reasons = corr["correlation_reasons"]
        corr_row.alert_count += 1
        corr_row.last_seen = now_dt
        if corr["risk_score"] > corr_row.highest_risk_score:
            corr_row.highest_risk_score = corr["risk_score"]
            corr_row.highest_risk_level = corr["risk_level"]

    canonical_input = {
        "alert_id": alert_id,
        "timestamp_iso": timestamp_iso,
        "attack_category": attack_category,
        "src_ip": src_ip,
        "src_port": src_port,
        "dst_ip": dst_ip,
        "dst_port": dst_port,
        "protocol": protocol,
        "confidence_score": confidence_score,
        "risk_score": corr["risk_score"],
        "risk_level": corr["risk_level"],
        "severity": corr["risk_level"],
        "description": description,
    }
    sha256_hex = compute_alert_sha256(canonical_input)

    alert_row = SecurityAlert(
        alert_id=alert_id,
        traffic_record_id=traffic_record_id,
        timestamp_iso=timestamp_iso,
        created_at=now_dt,
        attack_category=attack_category,
        src_ip=src_ip,
        src_port=src_port,
        dst_ip=dst_ip,
        dst_port=dst_port,
        dst_asset_name=dst_asset_name,
        dst_asset_criticality=dst_asset_criticality,
        protocol=protocol,
        confidence_score=confidence_score,
        risk_score=corr["risk_score"],
        risk_level=corr["risk_level"],
        severity=corr["risk_level"],
        description=description,
        investigation_status="NEW",
        evidence_source=evidence_source,
        evidence_details=evidence_details,
        correlation_group_id=corr["correlation_group_id"],
        original_sha256_hash=sha256_hex,
        last_integrity_status="PENDING",
    )
    db.add(alert_row)
    db.flush()

    expl_row = AlertExplanation(
        alert_id=alert_id,
        explainer_type=shap_result["explainer_type"],
        predicted_label=shap_result["predicted_label"],
        confidence=shap_result["confidence"],
        base_value=shap_result["base_value"],
        summary=shap_result["summary"],
        top_features=shap_result["top_features"],
        positive_factors=shap_result["positive_factors"],
        negative_factors=shap_result["negative_factors"],
        risk_breakdown=corr["risk_breakdown"],
    )
    db.add(expl_row)

    inv_row = AnalystInvestigation(
        alert_id=alert_id,
        analyst_name="CyberShield-AutoTriage",
        action="ALERT_CREATED",
        previous_status=None,
        new_status="NEW",
        notes=(
            f"Evidence source: {evidence_source}. "
            f"Detection confidence: {confidence_score*100:.1f}%, Risk: {corr['risk_level']} ({corr['risk_score']})."
        ),
    )
    db.add(inv_row)
    db.commit()

    bc_res = blockchain_service.record_alert_hash(alert_id, sha256_hex)
    tx_row = BlockchainTransactionRecord(
        alert_id=alert_id,
        alert_sha256_hash=sha256_hex,
        contract_address=bc_res.get("contract_address"),
        tx_hash=bc_res.get("tx_hash"),
        block_number=bc_res.get("block_number"),
        gas_used=bc_res.get("gas_used"),
        network_chain_id=bc_res.get("network_chain_id"),
        tx_status=bc_res["tx_status"],
        error_message=bc_res.get("error_message"),
    )
    db.add(tx_row)

    alert_row.last_integrity_status = (
        "VERIFIED" if bc_res["tx_status"] == "CONFIRMED" else bc_res["tx_status"]
    )
    if bc_res["tx_status"] == "CONFIRMED":
        alert_row.last_verified_at = datetime.now(timezone.utc)
    db.commit()
    db.refresh(alert_row)

    return serialize_alert(alert_row, include_relations=True)


def process_single_flow(
    db: Session,
    forced_scenario: Optional[str] = None,
) -> Dict[str, Any]:
    """Run full pipeline for one synthetic simulated traffic flow."""
    record = simulator.generate_record(forced_scenario=forced_scenario)
    pred = detector.predict(record)

    evidence_details = {
        "evidence_type": "SYNTHETIC_SIMULATION",
        "ml_predicted_label": pred["predicted_label"],
        "ml_confidence": pred["confidence"],
        "xgb_prediction": pred["xgb_prediction"],
        "xgb_confidence": pred["xgb_confidence"],
    }

    traffic_row = NetworkTrafficRecord(
        record_id=record["record_id"],
        timestamp=parse_iso_dt(record["timestamp"]),
        src_ip=record["src_ip"],
        dst_ip=record["dst_ip"],
        dst_asset_name=record["dst_asset_name"],
        src_port=record["src_port"],
        dst_port=record["dst_port"],
        protocol=record["protocol"],
        packet_count=record["packet_count"],
        flow_duration=record["flow_duration"],
        bytes_transferred=record["bytes_transferred"],
        connection_frequency=record["connection_frequency"],
        failed_login_count=record["failed_login_count"],
        simulated_category=record["simulated_category"],
        predicted_category=pred["predicted_label"],
        confidence_score=pred["confidence"],
        xgb_prediction=pred["xgb_prediction"],
        xgb_confidence=pred["xgb_confidence"],
        is_attack=pred["is_attack"],
        is_simulated=True,
        evidence_source="SIMULATION",
        sensor_interface=None,
        evidence_details=evidence_details,
        raw_features=pred["feature_values"],
    )
    db.add(traffic_row)
    db.commit()
    db.refresh(traffic_row)

    alert_payload: Optional[Dict[str, Any]] = None
    if pred["is_attack"]:
        shap_result = shap_service.explain(
            features_df=pred["features_df"],
            predicted_index=pred["predicted_index"],
            predicted_label=pred["predicted_label"],
            confidence=pred["confidence"],
        )
        description = (
            f"Detected {pred['predicted_label']} flow from {record['src_ip']}:{record['src_port']} "
            f"targeting {record['dst_asset_name']} ({record['dst_ip']}:{record['dst_port']}) "
            f"over {record['protocol']}."
        )
        alert_payload = _persist_alert_and_audit(
            db,
            traffic_record_id=record["record_id"],
            timestamp_iso=record["timestamp"],
            attack_category=pred["predicted_label"],
            src_ip=record["src_ip"],
            src_port=record["src_port"],
            dst_ip=record["dst_ip"],
            dst_port=record["dst_port"],
            dst_asset_name=record["dst_asset_name"],
            dst_asset_criticality=record["dst_asset_criticality"],
            protocol=record["protocol"],
            confidence_score=pred["confidence"],
            description=description,
            shap_result=shap_result,
            evidence_source="SIMULATION",
            evidence_details=evidence_details,
        )

    return {
        "traffic": serialize_traffic(traffic_row),
        "alert": alert_payload,
        "summary": compute_dashboard_summary(db),
    }


def process_observed_flow(
    db: Session,
    flow_record: Dict[str, Any],
    sensor_interface: Optional[str] = None,
) -> Dict[str, Any]:
    """Run existing ML + SHAP + correlation + blockchain pipeline on real captured network flows."""
    pred = detector.predict(flow_record)
    flow_evidence = flow_record.get("flow_derived_evidence") or {}
    indicators = flow_evidence.get("indicators") or []

    # Determine honest classification: ML prediction + flow-aggregation behavioral corroboration
    if pred["is_attack"]:
        final_category = pred["predicted_label"]
        is_attack = True
        evidence_source = "PACKET_CAPTURE"
        effective_confidence = pred["confidence"]
    elif indicators:
        final_category = indicators[0]["category"]
        is_attack = True
        evidence_source = "FLOW_AGGREGATION"
        # Keep ML confidence distinct; flow indicator confidence reflects multi-flow threshold breach
        effective_confidence = 0.88 if len(indicators) == 1 else 0.94
    else:
        final_category = "BENIGN"
        is_attack = False
        evidence_source = "PACKET_CAPTURE"
        effective_confidence = pred["confidence"]

    evidence_details = {
        "evidence_type": evidence_source,
        "sensor_interface": sensor_interface,
        "packet_derived": {
            "fwd_packets": flow_record.get("fwd_packets"),
            "bwd_packets": flow_record.get("bwd_packets"),
            "total_fwd_bytes": flow_record.get("total_fwd_bytes"),
            "total_bwd_bytes": flow_record.get("total_bwd_bytes"),
            "syn_flag_count": flow_record.get("syn_flag_count"),
            "ack_flag_count": flow_record.get("ack_flag_count"),
            "psh_flag_count": flow_record.get("psh_flag_count"),
            "rst_flag_count": flow_record.get("rst_flag_count"),
            "init_win_bytes_fwd": flow_record.get("init_win_bytes_fwd"),
        },
        "flow_derived": flow_evidence,
        "ml_model_output": {
            "rf_predicted_label": pred["predicted_label"],
            "rf_confidence": pred["confidence"],
            "xgb_prediction": pred["xgb_prediction"],
            "xgb_confidence": pred["xgb_confidence"],
            "note": (
                "CICIDS2017 RF model evaluated all 18 extracted flow features. "
                + (
                    f"Flow behavioral aggregation triggered {final_category} because single-flow packet features matched baseline LAN TCP stack."
                    if (not pred["is_attack"] and indicators)
                    else "ML classification matched packet-derived flow features."
                )
            ),
        },
    }

    traffic_row = NetworkTrafficRecord(
        record_id=flow_record["record_id"],
        timestamp=parse_iso_dt(flow_record["timestamp"]),
        src_ip=flow_record["src_ip"],
        dst_ip=flow_record["dst_ip"],
        dst_asset_name=flow_record.get("dst_asset_name", f"Device-1 ({flow_record['dst_ip']})"),
        src_port=flow_record["src_port"],
        dst_port=flow_record["dst_port"],
        protocol=flow_record["protocol"],
        packet_count=flow_record["packet_count"],
        flow_duration=flow_record["flow_duration"],
        bytes_transferred=flow_record["bytes_transferred"],
        connection_frequency=flow_record.get("connection_frequency", 0.0),
        failed_login_count=0,
        simulated_category="LIVE_NETWORK",
        predicted_category=final_category,
        confidence_score=effective_confidence,
        xgb_prediction=pred["xgb_prediction"],
        xgb_confidence=pred["xgb_confidence"],
        is_attack=is_attack,
        is_simulated=False,
        evidence_source=evidence_source,
        sensor_interface=sensor_interface,
        evidence_details=evidence_details,
        raw_features=pred["feature_values"],
    )
    db.add(traffic_row)
    db.commit()
    db.refresh(traffic_row)

    alert_payload: Optional[Dict[str, Any]] = None
    if is_attack:
        shap_result = shap_service.explain(
            features_df=pred["features_df"],
            predicted_index=pred["predicted_index"],
            predicted_label=pred["predicted_label"],
            confidence=pred["confidence"],
        )
        if evidence_source == "FLOW_AGGREGATION" and indicators:
            shap_result["summary"] = (
                f"Flow-derived detection: {indicators[0]['reason']}. "
                f"(Existing CICIDS2017 RF scored individual probe as {pred['predicted_label']} "
                f"at {pred['confidence']*100:.1f}% confidence; real SHAP drivers shown below.)"
            )

        reason_suffix = f" ({indicators[0]['reason']})" if indicators else ""
        description = (
            f"Observed {final_category} network activity from {flow_record['src_ip']}:{flow_record['src_port']} "
            f"to {flow_record['dst_ip']}:{flow_record['dst_port']} over {flow_record['protocol']}{reason_suffix}."
        )
        alert_payload = _persist_alert_and_audit(
            db,
            traffic_record_id=flow_record["record_id"],
            timestamp_iso=flow_record["timestamp"],
            attack_category=final_category,
            src_ip=flow_record["src_ip"],
            src_port=flow_record["src_port"],
            dst_ip=flow_record["dst_ip"],
            dst_port=flow_record["dst_port"],
            dst_asset_name=flow_record.get("dst_asset_name", f"Device-1 ({flow_record['dst_ip']})"),
            dst_asset_criticality=flow_record.get("dst_asset_criticality", "CRITICAL"),
            protocol=flow_record["protocol"],
            confidence_score=effective_confidence,
            description=description,
            shap_result=shap_result,
            evidence_source=evidence_source,
            evidence_details=evidence_details,
        )

    return {
        "traffic": serialize_traffic(traffic_row),
        "alert": alert_payload,
        "summary": compute_dashboard_summary(db),
    }


def process_application_event(db: Session, app_event: Dict[str, Any]) -> Dict[str, Any]:
    """Process authenticated application-log security evidence (Brute Force / SQL Injection)."""
    ts_iso = app_event.get("timestamp") or datetime.now(timezone.utc).isoformat()
    record_id = app_event.get("event_id") or f"APP-{uuid.uuid4().hex[:12].upper()}"
    category = app_event["attack_category"]
    src_ip = app_event["src_ip"]
    dst_ip = app_event["dst_ip"]
    dst_port = int(app_event.get("dst_port", 8000))
    protocol = app_event.get("protocol", "HTTP")
    reason = app_event["reason"]

    evidence_details = {
        "evidence_type": "APPLICATION_LOG",
        "reason": reason,
        "failed_login_count": app_event.get("failed_login_count", 0),
        "details": app_event.get("details") or {
            k: v
            for k, v in app_event.items()
            if k not in ("event_id", "timestamp", "attack_category", "src_ip", "dst_ip")
        },
        "limitation_note": (
            "Confirmed via Device 1 application security logs (not inferred from encrypted HTTPS "
            "packet payloads or raw packet counts alone)."
        ),
    }

    # Structured attribution for application-log detections
    top_features = []
    if category == "BRUTE FORCE":
        fails = int(app_event.get("failed_login_count", 5))
        top_features = [
            {
                "feature": "Failed Login Count (60s)",
                "display_name": "Auth Failed Logins (60s)",
                "feature_value": fails,
                "shap_value": 0.48,
                "abs_shap_value": 0.48,
                "direction": "POSITIVE",
            },
            {
                "feature": "Target Auth Endpoint",
                "display_name": "Targeted Login Endpoint",
                "feature_value": dst_port,
                "shap_value": 0.22,
                "abs_shap_value": 0.22,
                "direction": "POSITIVE",
            },
        ]
    else:
        matched = app_event.get("matched_rules") or app_event.get("details", {}).get("matched_rules") or ["SQLi Pattern"]
        top_features = [
            {
                "feature": "SQLi Rule Match Count",
                "display_name": "HTTP SQLi Signatures Matched",
                "feature_value": len(matched),
                "shap_value": 0.52,
                "abs_shap_value": 0.52,
                "direction": "POSITIVE",
            },
            {
                "feature": "Target HTTP Port",
                "display_name": "HTTP Service Port",
                "feature_value": dst_port,
                "shap_value": 0.18,
                "abs_shap_value": 0.18,
                "direction": "POSITIVE",
            },
        ]

    expl_payload = {
        "explainer_type": "Application Security Log Evidence",
        "predicted_label": category,
        "confidence": 0.96,
        "base_value": 0.1,
        "summary": reason,
        "top_features": top_features,
        "positive_factors": top_features,
        "negative_factors": [],
    }

    alert_payload = _persist_alert_and_audit(
        db,
        traffic_record_id=record_id,
        timestamp_iso=ts_iso,
        attack_category=category,
        src_ip=src_ip,
        src_port=0,
        dst_ip=dst_ip,
        dst_port=dst_port,
        dst_asset_name=f"Device-1 Lab App ({dst_ip})",
        dst_asset_criticality="CRITICAL",
        protocol=protocol,
        confidence_score=0.96,
        description=reason,
        shap_result=expl_payload,
        evidence_source="APPLICATION_LOG",
        evidence_details=evidence_details,
    )

    return {
        "alert": alert_payload,
        "summary": compute_dashboard_summary(db),
    }


class SimulationRunner:
    """Async background loop driving continuous simulated traffic & WebSocket updates."""

    def __init__(self) -> None:
        self._task: Optional[asyncio.Task] = None

    def ensure_started(self) -> None:
        if self._task is None or self._task.done():
            self._task = asyncio.create_task(self._loop())

    async def stop_task(self) -> None:
        simulator.stop()
        if self._task and not self._task.done():
            self._task.cancel()
            try:
                await self._task
            except asyncio.CancelledError:
                pass
            self._task = None

    async def _loop(self) -> None:
        logger.info("Simulation background loop started.")
        try:
            while simulator.config.is_running:
                try:
                    result = await asyncio.to_thread(self._run_one_step)
                    await ws_manager.broadcast(
                        {
                            "type": "LIVE_EVENT",
                            "payload": result,
                            "simulator": simulator.get_status(),
                        }
                    )
                except Exception as exc:
                    logger.exception("Error in simulation pipeline step: %s", exc)
                await asyncio.sleep(simulator.config.interval_seconds)
        except asyncio.CancelledError:
            logger.info("Simulation background loop stopped.")

    def _run_one_step(self) -> Dict[str, Any]:
        db = SessionLocal()
        try:
            return process_single_flow(db)
        finally:
            db.close()


class SensorPipelineRunner:
    """Bridges live Device 1 packet capture -> bidirectional flow aggregation -> ML + Blockchain."""

    def __init__(self) -> None:
        self.aggregator = BidirectionalFlowAggregator()
        self.sensor = NetworkPacketSensor(on_packet=self._on_packet)
        self._flow_queue: queue.Queue = queue.Queue(maxsize=2000)
        self._task: Optional[asyncio.Task] = None

    def _on_packet(self, pkt: CapturedPacket) -> None:
        ready_flows = self.aggregator.add_packet(pkt, target_ip=self.sensor.interface_ip)
        for fl in ready_flows:
            try:
                self._flow_queue.put_nowait(fl)
            except queue.Full:
                pass

    def start_sensor(
        self,
        interface_id: Optional[str] = None,
        capture_filter: Optional[str] = None,
        port_scan_threshold: Optional[int] = None,
        dos_flow_rate_threshold: Optional[int] = None,
    ) -> Dict[str, Any]:
        if port_scan_threshold is not None:
            self.aggregator.port_scan_threshold = port_scan_threshold
        if dos_flow_rate_threshold is not None:
            self.aggregator.dos_flow_rate_threshold = dos_flow_rate_threshold
        status = self.sensor.start(interface_id=interface_id, capture_filter=capture_filter)
        self.ensure_task()
        return self.get_status(status)

    def ensure_task(self) -> None:
        if self._task is None or self._task.done():
            self._task = asyncio.create_task(self._loop())

    async def stop_sensor(self) -> Dict[str, Any]:
        self.sensor.stop()
        if self._task and not self._task.done():
            self._task.cancel()
            try:
                await self._task
            except asyncio.CancelledError:
                pass
            self._task = None
        # Flush remaining buffered flows cleanly
        for fl in self.aggregator.flush_expired(now=9e12):
            await asyncio.to_thread(self._process_flow_sync, fl, self.sensor.selected_interface)
        return self.get_status()

    def get_status(self, sensor_status: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        st = sensor_status or self.sensor.get_status()
        st["flows_generated"] = self.aggregator.total_flows_generated
        st["port_scan_threshold"] = self.aggregator.port_scan_threshold
        st["dos_flow_rate_threshold"] = self.aggregator.dos_flow_rate_threshold
        return st

    def _process_flow_sync(
        self, flow_record: Dict[str, Any], interface_name: Optional[str]
    ) -> Dict[str, Any]:
        db = SessionLocal()
        try:
            return process_observed_flow(db, flow_record, sensor_interface=interface_name)
        finally:
            db.close()

    async def _loop(self) -> None:
        logger.info("Live Network Sensor processing loop started.")
        tick = 0
        try:
            while self.sensor.is_running:
                expired = self.aggregator.flush_expired()
                for fl in expired:
                    try:
                        self._flow_queue.put_nowait(fl)
                    except queue.Full:
                        break

                processed_any = False
                while not self._flow_queue.empty():
                    fl = self._flow_queue.get_nowait()
                    result = await asyncio.to_thread(
                        self._process_flow_sync, fl, self.sensor.selected_interface
                    )
                    processed_any = True
                    await ws_manager.broadcast(
                        {
                            "type": "LIVE_EVENT",
                            "payload": result,
                            "simulator": simulator.get_status(),
                            "sensor": self.get_status(),
                        }
                    )

                tick += 1
                if processed_any or tick % 4 == 0:
                    await ws_manager.broadcast(
                        {
                            "type": "SENSOR_STATUS",
                            "sensor": self.get_status(),
                        }
                    )
                await asyncio.sleep(0.5)
        except asyncio.CancelledError:
            logger.info("Live Network Sensor processing loop stopped.")


simulation_runner = SimulationRunner()
sensor_runner = SensorPipelineRunner()
