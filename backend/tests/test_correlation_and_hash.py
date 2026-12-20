from app.blockchain.audit_service import compute_alert_sha256
from app.correlation.correlator import correlate_alert


def test_canonical_sha256_deterministic_and_sensitive():
    base = {
        "alert_id": "ALT-TEST-1",
        "timestamp_iso": "2026-12-01T10:00:00+00:00",
        "attack_category": "PORT SCAN",
        "src_ip": "45.155.205.91",
        "src_port": 51234,
        "dst_ip": "10.0.1.10",
        "dst_port": 3306,
        "protocol": "TCP",
        "confidence_score": 0.85,
        "risk_score": 68.5,
        "risk_level": "HIGH",
        "severity": "HIGH",
        "description": "Port scan detected",
    }
    h1 = compute_alert_sha256(base)
    h2 = compute_alert_sha256(dict(base))
    assert h1 == h2
    assert len(h1) == 64

    tampered = dict(base)
    tampered["severity"] = "LOW"
    h3 = compute_alert_sha256(tampered)
    assert h1 != h3


def test_correlation_and_separate_risk_scoring():
    recent = [
        {
            "alert_id": "ALT-1",
            "timestamp": "2026-12-01T10:00:00+00:00",
            "src_ip": "185.220.101.42",
            "dst_ip": "10.0.2.15",
            "attack_category": "PORT SCAN",
            "correlation_group_id": "CORR-AAA111",
        }
    ]
    new_alert = {
        "alert_id": "ALT-2",
        "timestamp": "2026-12-01T10:02:00+00:00",
        "src_ip": "185.220.101.42",
        "dst_ip": "10.0.2.15",
        "dst_asset_name": "Customer-DB-Prod",
        "dst_asset_criticality": "CRITICAL",
        "attack_category": "SQL INJECTION",
        "confidence_score": 0.82,
    }
    res = correlate_alert(new_alert, recent)
    assert res["correlation_group_id"] == "CORR-AAA111"
    assert res["has_escalation_pattern"] is True
    assert res["risk_level"] == "CRITICAL"
    assert res["risk_score"] >= 80.0
    assert "analyst confirmation" in res["analyst_caution"].lower()
