"""Threat correlation and risk-scoring engine for CyberShield AI.

Groups potentially related alerts by source IP, target system, timestamp window,
and attack progression patterns without assuming correlated alerts always come
from the same actor. Computes risk score separately from ML model confidence.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Dict, List, Optional, Tuple
import uuid


BASE_CATEGORY_SEVERITY: Dict[str, float] = {
    "SQL INJECTION": 38.0,
    "DOS": 34.0,
    "BRUTE FORCE": 28.0,
    "PORT SCAN": 18.0,
    "BENIGN": 0.0,
}

ASSET_CRITICALITY_WEIGHT: Dict[str, float] = {
    "CRITICAL": 25.0,
    "HIGH": 18.0,
    "MEDIUM": 11.0,
    "LOW": 5.0,
}

ATTACK_STAGE_ORDER: Dict[str, int] = {
    "PORT SCAN": 1,
    "BRUTE FORCE": 2,
    "SQL INJECTION": 3,
    "DOS": 4,
}


def parse_iso_dt(value: str | datetime) -> datetime:
    if isinstance(value, datetime):
        return value if value.tzinfo else value.replace(tzinfo=timezone.utc)
    dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def score_to_risk_level(score: float) -> str:
    if score >= 80.0:
        return "CRITICAL"
    if score >= 60.0:
        return "HIGH"
    if score >= 40.0:
        return "MEDIUM"
    return "LOW"


def compute_risk_score(
    attack_category: str,
    model_confidence: float,
    asset_criticality: str,
    related_alert_count: int,
    has_escalation_pattern: bool,
) -> Tuple[float, str, Dict[str, float]]:
    """Calculate a transparent 0-100 risk score independent from raw ML confidence."""
    severity_pts = BASE_CATEGORY_SEVERITY.get(attack_category, 20.0)
    confidence_pts = max(0.0, min(1.0, float(model_confidence))) * 20.0
    asset_pts = ASSET_CRITICALITY_WEIGHT.get(asset_criticality.upper(), 10.0)
    evidence_pts = min(12.0, related_alert_count * 3.0) + (5.0 if has_escalation_pattern else 0.0)
    evidence_pts = min(17.0, evidence_pts)

    total = round(min(100.0, severity_pts + confidence_pts + asset_pts + evidence_pts), 2)
    level = score_to_risk_level(total)
    breakdown = {
        "attack_severity_points": round(severity_pts, 2),
        "confidence_points": round(confidence_pts, 2),
        "asset_importance_points": round(asset_pts, 2),
        "corroborating_evidence_points": round(evidence_pts, 2),
    }
    return total, level, breakdown


def correlate_alert(
    new_alert: Dict,
    recent_alerts: List[Dict],
    window_minutes: int = 20,
) -> Dict:
    """Identify potentially related recent alerts and assemble correlation metadata."""
    now_dt = parse_iso_dt(new_alert["timestamp"])
    cutoff = now_dt - timedelta(minutes=window_minutes)

    related: List[Dict] = []
    reasons: List[str] = []
    matched_group_id: Optional[str] = None

    for prev in recent_alerts:
        prev_dt = parse_iso_dt(prev["timestamp"])
        if prev_dt < cutoff:
            continue

        same_src = prev["src_ip"] == new_alert["src_ip"]
        same_dst = prev["dst_ip"] == new_alert["dst_ip"]
        same_cat = prev["attack_category"] == new_alert["attack_category"]

        if same_src or (same_dst and same_cat):
            related.append(prev)
            if prev.get("correlation_group_id") and not matched_group_id:
                matched_group_id = prev["correlation_group_id"]
            if same_src and same_dst:
                reasons.append(
                    f"Shared source ({new_alert['src_ip']}) and target ({new_alert['dst_ip']})"
                )
            elif same_src:
                reasons.append(f"Repeated activity from source IP {new_alert['src_ip']}")
            elif same_dst:
                reasons.append(
                    f"Concurrent {new_alert['attack_category']} targeting {new_alert['dst_ip']}"
                )

    distinct_categories = {a["attack_category"] for a in related} | {new_alert["attack_category"]}
    stages = sorted(
        distinct_categories,
        key=lambda c: ATTACK_STAGE_ORDER.get(c, 99),
    )
    has_escalation = len(distinct_categories) >= 2

    if related:
        group_id = matched_group_id or f"CORR-{uuid.uuid4().hex[:10].upper()}"
        unique_reasons = list(dict.fromkeys(reasons))[:4]
        if has_escalation:
            sequence_title = (
                f"Potential Multi-Stage Sequence ({' -> '.join(stages)}) "
                f"involving {new_alert['dst_asset_name']}"
            )
        else:
            sequence_title = (
                f"Repeated {new_alert['attack_category']} Pattern against "
                f"{new_alert['dst_asset_name']}"
            )
    else:
        group_id = f"CORR-{uuid.uuid4().hex[:10].upper()}"
        unique_reasons = ["Isolated initial detection within correlation window"]
        sequence_title = f"Single {new_alert['attack_category']} Event ({new_alert['dst_asset_name']})"

    risk_score, risk_level, breakdown = compute_risk_score(
        attack_category=new_alert["attack_category"],
        model_confidence=new_alert["confidence_score"],
        asset_criticality=new_alert.get("dst_asset_criticality", "MEDIUM"),
        related_alert_count=len(related),
        has_escalation_pattern=has_escalation,
    )

    return {
        "correlation_group_id": group_id,
        "sequence_title": sequence_title,
        "related_alert_ids": [a["alert_id"] for a in related],
        "related_count": len(related),
        "has_escalation_pattern": has_escalation,
        "attack_stages": stages,
        "correlation_reasons": unique_reasons,
        "analyst_caution": (
            "Potentially related events grouped by IP, asset, and temporal proximity; "
            "shared attribution is probabilistic and requires analyst confirmation."
        ),
        "risk_score": risk_score,
        "risk_level": risk_level,
        "risk_breakdown": breakdown,
    }
