"""FastAPI REST and WebSocket endpoints for CyberShield AI (including Device 1 Sensor & Lab Targets)."""

from __future__ import annotations

import csv
import io
import uuid
from datetime import datetime, timezone
from typing import Optional

from fastapi import (
    APIRouter,
    Depends,
    Header,
    HTTPException,
    Query,
    Request,
    WebSocket,
    WebSocketDisconnect,
)
from fastapi.responses import StreamingResponse
from sqlalchemy import desc
from sqlalchemy.orm import Session, joinedload

from app.blockchain.audit_service import blockchain_service, compute_alert_sha256
from app.config import settings
from app.database.db import check_db_health, get_db
from app.database.models import (
    AnalystInvestigation,
    AttackTestRun,
    NetworkTrafficRecord,
    SecurityAlert,
    ThreatCorrelationRecord,
)
from app.lab_targets.lab_apps import is_authorized_lab_ip, lab_targets
from app.ml.detector import detector
from app.models.schemas import (
    AppSecurityEventRequest,
    AttackTestReportRequest,
    InvestigationUpdateRequest,
    LabAuthRequest,
    LabVulnSearchRequest,
    ManualGenerateRequest,
    ObservedFlowIngestRequest,
    SensorStartRequest,
    SimulatorConfigUpdate,
    TamperTestRequest,
)
from app.sensor.packet_capture import list_network_interfaces
from app.services.pipeline_service import (
    compute_dashboard_summary,
    process_application_event,
    process_observed_flow,
    process_single_flow,
    sensor_runner,
    serialize_alert,
    serialize_traffic,
    simulation_runner,
)
from app.services.ws_manager import ws_manager
from app.simulator.traffic_simulator import simulator

router = APIRouter()


def verify_lab_api_key(x_cybershield_key: Optional[str] = Header(default=None)):
    if not x_cybershield_key or x_cybershield_key != settings.LAB_API_KEY:
        raise HTTPException(status_code=401, detail="Invalid or missing X-CyberShield-Key")


def verify_authorized_lan(request: Request) -> str:
    client_ip = request.client.host if request.client else "127.0.0.1"
    if not is_authorized_lab_ip(client_ip):
        raise HTTPException(
            status_code=403,
            detail=f"Lab target endpoints are restricted to authorized private LAN/loopback IPs (got {client_ip}).",
        )
    return client_ip


@router.get("/api/health")
def health_check():
    db_ok = check_db_health()
    bc_status = blockchain_service.get_status()
    model_loaded = detector.loaded
    return {
        "status": "ok" if db_ok and model_loaded else "degraded",
        "database_connected": db_ok,
        "ml_model_loaded": model_loaded,
        "blockchain": bc_status,
        "simulator": simulator.get_status(),
        "sensor": sensor_runner.get_status(),
    }


@router.get("/api/dashboard/summary")
def get_dashboard_summary(db: Session = Depends(get_db)):
    summary = compute_dashboard_summary(db)

    recent_traffic = (
        db.query(NetworkTrafficRecord)
        .order_by(desc(NetworkTrafficRecord.timestamp))
        .limit(40)
        .all()
    )
    recent_alerts = (
        db.query(SecurityAlert)
        .options(
            joinedload(SecurityAlert.explanation),
            joinedload(SecurityAlert.blockchain_txs),
            joinedload(SecurityAlert.investigations),
        )
        .order_by(desc(SecurityAlert.created_at))
        .limit(15)
        .all()
    )

    return {
        "summary": summary,
        "simulator": simulator.get_status(),
        "sensor": sensor_runner.get_status(),
        "blockchain": blockchain_service.get_status(),
        "recent_traffic": [serialize_traffic(r) for r in reversed(recent_traffic)],
        "recent_alerts": [serialize_alert(a) for a in recent_alerts],
    }


# ---------------- Simulator Routes ---------------- #

@router.get("/api/simulator/status")
def get_simulator_status():
    return simulator.get_status()


@router.post("/api/simulator/start")
async def start_simulator():
    status = simulator.start()
    simulation_runner.ensure_started()
    await ws_manager.broadcast({"type": "SIMULATOR_STATUS", "simulator": status})
    return status


@router.post("/api/simulator/stop")
async def stop_simulator():
    await simulation_runner.stop_task()
    status = simulator.get_status()
    await ws_manager.broadcast({"type": "SIMULATOR_STATUS", "simulator": status})
    return status


@router.post("/api/simulator/config")
async def update_simulator_config(payload: SimulatorConfigUpdate):
    try:
        status = simulator.update_config(
            interval_seconds=payload.interval_seconds,
            attack_probability=payload.attack_probability,
            manual_scenario=payload.manual_scenario if payload.manual_scenario is not None else "__UNCHANGED__",
            attack_weights=payload.attack_weights,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    await ws_manager.broadcast({"type": "SIMULATOR_STATUS", "simulator": status})
    return status


@router.post("/api/simulator/generate-once")
async def generate_single_traffic(
    payload: ManualGenerateRequest, db: Session = Depends(get_db)
):
    result = process_single_flow(db, forced_scenario=payload.scenario)
    await ws_manager.broadcast(
        {
            "type": "LIVE_EVENT",
            "payload": result,
            "simulator": simulator.get_status(),
        }
    )
    return result


# ---------------- Device 1 Network Sensor Routes ---------------- #

@router.get("/api/sensor/interfaces")
def get_sensor_interfaces():
    return {
        "interfaces": list_network_interfaces(),
        "status": sensor_runner.get_status(),
    }


@router.get("/api/sensor/status")
def get_sensor_status():
    return sensor_runner.get_status()


@router.post("/api/sensor/start")
async def start_sensor(payload: SensorStartRequest):
    try:
        status = sensor_runner.start_sensor(
            interface_id=payload.interface_id,
            capture_filter=payload.capture_filter,
            port_scan_threshold=payload.port_scan_threshold,
            dos_flow_rate_threshold=payload.dos_flow_rate_threshold,
        )
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    except Exception as exc:
        raise HTTPException(status_code=500, detail=str(exc)) from exc

    await ws_manager.broadcast({"type": "SENSOR_STATUS", "sensor": status})
    return status


@router.post("/api/sensor/stop")
async def stop_sensor():
    status = await sensor_runner.stop_sensor()
    await ws_manager.broadcast({"type": "SENSOR_STATUS", "sensor": status})
    return status


@router.post("/api/sensor/flows", dependencies=[Depends(verify_lab_api_key)])
async def ingest_observed_flow(
    payload: ObservedFlowIngestRequest, db: Session = Depends(get_db)
):
    """Authenticated endpoint for authorized Device 1 sensor workers to submit flow records."""
    flow_record = {
        "record_id": f"FLW-{uuid.uuid4().hex[:12].upper()}",
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "dst_asset_name": f"Device-1 ({payload.dst_ip})",
        "dst_asset_criticality": "CRITICAL",
        **payload.model_dump(),
    }
    result = process_observed_flow(
        db, flow_record, sensor_interface=payload.sensor_interface
    )
    await ws_manager.broadcast(
        {
            "type": "LIVE_EVENT",
            "payload": result,
            "simulator": simulator.get_status(),
            "sensor": sensor_runner.get_status(),
        }
    )
    return result


@router.post("/api/sensor/app-events", dependencies=[Depends(verify_lab_api_key)])
async def ingest_app_security_event(
    payload: AppSecurityEventRequest, db: Session = Depends(get_db)
):
    """Authenticated endpoint for application security logs (auth failures, HTTP SQLi logs)."""
    result = process_application_event(
        db,
        {
            "event_id": f"APP-{uuid.uuid4().hex[:12].upper()}",
            "timestamp": datetime.now(timezone.utc).isoformat(),
            **payload.model_dump(),
        },
    )
    await ws_manager.broadcast(
        {
            "type": "LIVE_EVENT",
            "payload": result,
            "simulator": simulator.get_status(),
            "sensor": sensor_runner.get_status(),
        }
    )
    return result


# ---------------- Device 1 Lab Target Applications (Authorized LAN Only) ---------------- #

@router.get("/api/lab/info")
def get_lab_info(request: Request):
    client_ip = verify_authorized_lan(request)
    return {
        "client_ip": client_ip,
        "interfaces": list_network_interfaces(),
        "lab_endpoints": {
            "auth_login": "/api/lab/auth/login",
            "vuln_search": "/api/lab/vuln/products/search",
            "load_target": "/api/lab/load-target",
        },
        "dummy_test_username": "lab_student",
        "note": "Dummy sandbox targets restricted to authorized private LAN/loopback traffic.",
    }


@router.post("/api/lab/auth/login")
async def lab_auth_login(
    payload: LabAuthRequest, request: Request, db: Session = Depends(get_db)
):
    client_ip = verify_authorized_lan(request)
    host_ip = request.url.hostname or "127.0.0.1"
    host_port = request.url.port or settings.BACKEND_PORT
    res = lab_targets.handle_login(
        src_ip=client_ip,
        dst_ip=host_ip,
        dst_port=host_port,
        username=payload.username,
        password=payload.password,
    )

    alert_created = None
    if res["security_event"]:
        pipeline_out = process_application_event(db, res["security_event"])
        alert_created = pipeline_out.get("alert")
        await ws_manager.broadcast(
            {
                "type": "LIVE_EVENT",
                "payload": pipeline_out,
                "simulator": simulator.get_status(),
                "sensor": sensor_runner.get_status(),
            }
        )

    if not res["authenticated"]:
        return {
            "authenticated": False,
            "recent_failures_60s": res["recent_failures_60s"],
            "alert_triggered": bool(alert_created),
            "alert_id": alert_created["alert_id"] if alert_created else None,
        }
    return {"authenticated": True, "username": payload.username}


@router.get("/api/lab/vuln/products/search")
@router.post("/api/lab/vuln/products/search")
async def lab_vuln_search(
    request: Request,
    q: Optional[str] = Query(default=None),
    payload: Optional[LabVulnSearchRequest] = None,
    db: Session = Depends(get_db),
):
    client_ip = verify_authorized_lan(request)
    query_str = q if q is not None else (payload.query if payload else "")
    host_ip = request.url.hostname or "127.0.0.1"
    host_port = request.url.port or settings.BACKEND_PORT

    res = lab_targets.handle_vuln_search(
        src_ip=client_ip,
        dst_ip=host_ip,
        dst_port=host_port,
        query=query_str,
    )

    alert_created = None
    if res["security_event"]:
        pipeline_out = process_application_event(db, res["security_event"])
        alert_created = pipeline_out.get("alert")
        await ws_manager.broadcast(
            {
                "type": "LIVE_EVENT",
                "payload": pipeline_out,
                "simulator": simulator.get_status(),
                "sensor": sensor_runner.get_status(),
            }
        )

    return {
        "query": res["query"],
        "results": res["results"],
        "sqli_detected": res["sqli_detected"],
        "matched_rules": res["matched_rules"],
        "alert_id": alert_created["alert_id"] if alert_created else None,
    }


@router.get("/api/lab/load-target")
def lab_load_target(request: Request):
    verify_authorized_lan(request)
    return lab_targets.record_load_hit()


@router.get("/api/lab/logs")
def get_lab_logs():
    return lab_targets.get_recent_logs()


# ---------------- Device 2 Attack Test Reporting (Separated from Sensor Detections) ---------------- #

@router.get("/api/tests/runs")
def list_attack_test_runs(
    limit: int = Query(default=30, ge=1, le=200), db: Session = Depends(get_db)
):
    rows = (
        db.query(AttackTestRun)
        .order_by(desc(AttackTestRun.started_at))
        .limit(limit)
        .all()
    )
    return {
        "items": [
            {
                "test_id": r.test_id,
                "scenario": r.scenario,
                "source_device": r.source_device,
                "target_ip": r.target_ip,
                "target_port": r.target_port,
                "status": r.status,
                "summary": r.summary,
                "metrics": r.metrics,
                "started_at": r.started_at.isoformat() if r.started_at else None,
                "completed_at": r.completed_at.isoformat() if r.completed_at else None,
            }
            for r in rows
        ]
    }


@router.post("/api/tests/runs", dependencies=[Depends(verify_lab_api_key)])
async def report_attack_test_run(
    payload: AttackTestReportRequest, db: Session = Depends(get_db)
):
    row = db.query(AttackTestRun).filter(AttackTestRun.test_id == payload.test_id).first()
    now = datetime.now(timezone.utc)
    if row is None:
        row = AttackTestRun(
            test_id=payload.test_id,
            scenario=payload.scenario,
            source_device=payload.source_device,
            target_ip=payload.target_ip,
            target_port=payload.target_port,
            status=payload.status,
            summary=payload.summary,
            metrics=payload.metrics,
            started_at=now,
            completed_at=now if payload.status in ("COMPLETED", "STOPPED", "FAILED") else None,
        )
        db.add(row)
    else:
        row.status = payload.status
        row.summary = payload.summary
        row.metrics = payload.metrics
        if payload.status in ("COMPLETED", "STOPPED", "FAILED"):
            row.completed_at = now
    db.commit()
    db.refresh(row)

    item = {
        "test_id": row.test_id,
        "scenario": row.scenario,
        "source_device": row.source_device,
        "target_ip": row.target_ip,
        "target_port": row.target_port,
        "status": row.status,
        "summary": row.summary,
        "metrics": row.metrics,
        "started_at": row.started_at.isoformat() if row.started_at else None,
        "completed_at": row.completed_at.isoformat() if row.completed_at else None,
    }
    await ws_manager.broadcast({"type": "TEST_RUN_UPDATE", "test_run": item})
    return item


# ---------------- Traffic, Alerts, Correlations, Blockchain, Analytics ---------------- #

@router.get("/api/traffic")
def list_traffic(
    limit: int = Query(default=60, ge=1, le=500),
    attacks_only: bool = Query(default=False),
    evidence_source: Optional[str] = Query(default=None),
    db: Session = Depends(get_db),
):
    q = db.query(NetworkTrafficRecord)
    if attacks_only:
        q = q.filter(NetworkTrafficRecord.is_attack.is_(True))
    if evidence_source == "LIVE":
        q = q.filter(NetworkTrafficRecord.is_simulated.is_(False))
    elif evidence_source and evidence_source != "ALL":
        q = q.filter(NetworkTrafficRecord.evidence_source == evidence_source)
    rows = q.order_by(desc(NetworkTrafficRecord.timestamp)).limit(limit).all()
    return {"items": [serialize_traffic(r) for r in rows]}


@router.get("/api/alerts")
def list_alerts(
    limit: int = Query(default=100, ge=1, le=500),
    category: Optional[str] = None,
    risk_level: Optional[str] = None,
    evidence_source: Optional[str] = None,
    db: Session = Depends(get_db),
):
    q = db.query(SecurityAlert).options(
        joinedload(SecurityAlert.explanation),
        joinedload(SecurityAlert.blockchain_txs),
        joinedload(SecurityAlert.investigations),
    )
    if category:
        q = q.filter(SecurityAlert.attack_category == category)
    if risk_level:
        q = q.filter(SecurityAlert.risk_level == risk_level)
    if evidence_source and evidence_source != "ALL":
        q = q.filter(SecurityAlert.evidence_source == evidence_source)
    alerts = q.order_by(desc(SecurityAlert.created_at)).limit(limit).all()
    return {"items": [serialize_alert(a) for a in alerts]}


@router.get("/api/alerts/{alert_id}")
def get_alert_detail(alert_id: str, db: Session = Depends(get_db)):
    alert = (
        db.query(SecurityAlert)
        .options(
            joinedload(SecurityAlert.explanation),
            joinedload(SecurityAlert.blockchain_txs),
            joinedload(SecurityAlert.investigations),
        )
        .filter(SecurityAlert.alert_id == alert_id)
        .first()
    )
    if not alert:
        raise HTTPException(status_code=404, detail=f"Alert {alert_id} not found")
    return serialize_alert(alert, include_relations=True)


@router.post("/api/alerts/{alert_id}/investigate")
def update_investigation(
    alert_id: str, payload: InvestigationUpdateRequest, db: Session = Depends(get_db)
):
    alert = db.query(SecurityAlert).filter(SecurityAlert.alert_id == alert_id).first()
    if not alert:
        raise HTTPException(status_code=404, detail=f"Alert {alert_id} not found")

    prev = alert.investigation_status
    alert.investigation_status = payload.status
    inv = AnalystInvestigation(
        alert_id=alert_id,
        analyst_name=payload.analyst_name,
        action="STATUS_UPDATED",
        previous_status=prev,
        new_status=payload.status,
        notes=payload.notes,
    )
    db.add(inv)
    db.commit()
    db.refresh(alert)
    return serialize_alert(alert, include_relations=True)


@router.get("/api/correlations")
def list_correlations(
    limit: int = Query(default=40, ge=1, le=200), db: Session = Depends(get_db)
):
    groups = (
        db.query(ThreatCorrelationRecord)
        .order_by(desc(ThreatCorrelationRecord.last_seen))
        .limit(limit)
        .all()
    )

    items = []
    for g in groups:
        group_alerts = (
            db.query(SecurityAlert)
            .filter(SecurityAlert.correlation_group_id == g.correlation_group_id)
            .order_by(SecurityAlert.created_at.asc())
            .all()
        )
        items.append(
            {
                "correlation_group_id": g.correlation_group_id,
                "sequence_title": g.sequence_title,
                "primary_src_ip": g.primary_src_ip,
                "target_dst_ip": g.target_dst_ip,
                "target_asset_name": g.target_asset_name,
                "attack_stages": g.attack_stages,
                "correlation_reasons": g.correlation_reasons,
                "analyst_caution": g.analyst_caution,
                "alert_count": g.alert_count,
                "highest_risk_level": g.highest_risk_level,
                "highest_risk_score": g.highest_risk_score,
                "first_seen": g.first_seen.isoformat() if g.first_seen else None,
                "last_seen": g.last_seen.isoformat() if g.last_seen else None,
                "timeline": [
                    {
                        "alert_id": a.alert_id,
                        "timestamp": a.timestamp_iso,
                        "attack_category": a.attack_category,
                        "evidence_source": a.evidence_source,
                        "src_ip": a.src_ip,
                        "dst_ip": a.dst_ip,
                        "dst_port": a.dst_port,
                        "confidence_score": a.confidence_score,
                        "risk_score": a.risk_score,
                        "risk_level": a.risk_level,
                    }
                    for a in group_alerts
                ],
            }
        )
    return {"items": items}


@router.get("/api/blockchain/audit")
def list_blockchain_audit(
    limit: int = Query(default=100, ge=1, le=500), db: Session = Depends(get_db)
):
    alerts = (
        db.query(SecurityAlert)
        .options(joinedload(SecurityAlert.blockchain_txs))
        .order_by(desc(SecurityAlert.created_at))
        .limit(limit)
        .all()
    )
    records = []
    for a in alerts:
        latest_tx = (
            sorted(a.blockchain_txs, key=lambda t: t.id, reverse=True)[0]
            if a.blockchain_txs
            else None
        )
        current_hash = compute_alert_sha256(
            {
                "alert_id": a.alert_id,
                "timestamp_iso": a.timestamp_iso,
                "attack_category": a.attack_category,
                "src_ip": a.src_ip,
                "src_port": a.src_port,
                "dst_ip": a.dst_ip,
                "dst_port": a.dst_port,
                "protocol": a.protocol,
                "confidence_score": a.confidence_score,
                "risk_score": a.risk_score,
                "risk_level": a.risk_level,
                "severity": a.severity,
                "description": a.description,
            }
        )
        records.append(
            {
                "alert_id": a.alert_id,
                "timestamp": a.timestamp_iso,
                "attack_category": a.attack_category,
                "evidence_source": a.evidence_source,
                "severity": a.severity,
                "risk_level": a.risk_level,
                "original_sha256_hash": a.original_sha256_hash,
                "current_recalculated_hash": current_hash,
                "tx_hash": latest_tx.tx_hash if latest_tx else None,
                "block_number": latest_tx.block_number if latest_tx else None,
                "gas_used": latest_tx.gas_used if latest_tx else None,
                "tx_status": latest_tx.tx_status if latest_tx else "PENDING",
                "integrity_status": a.last_integrity_status,
                "last_verified_at": a.last_verified_at.isoformat() if a.last_verified_at else None,
                "contract_address": latest_tx.contract_address if latest_tx else None,
            }
        )

    return {
        "blockchain": blockchain_service.get_status(),
        "items": records,
    }


@router.post("/api/blockchain/verify/{alert_id}")
async def verify_alert_integrity(alert_id: str, db: Session = Depends(get_db)):
    alert = (
        db.query(SecurityAlert)
        .options(joinedload(SecurityAlert.blockchain_txs))
        .filter(SecurityAlert.alert_id == alert_id)
        .first()
    )
    if not alert:
        raise HTTPException(status_code=404, detail=f"Alert {alert_id} not found")

    recalculated_hash = compute_alert_sha256(
        {
            "alert_id": alert.alert_id,
            "timestamp_iso": alert.timestamp_iso,
            "attack_category": alert.attack_category,
            "src_ip": alert.src_ip,
            "src_port": alert.src_port,
            "dst_ip": alert.dst_ip,
            "dst_port": alert.dst_port,
            "protocol": alert.protocol,
            "confidence_score": alert.confidence_score,
            "risk_score": alert.risk_score,
            "risk_level": alert.risk_level,
            "severity": alert.severity,
            "description": alert.description,
        }
    )

    result = blockchain_service.verify_alert_integrity(alert_id, recalculated_hash)
    alert.last_integrity_status = result["status"]
    alert.last_verified_at = datetime.now(timezone.utc)

    inv = AnalystInvestigation(
        alert_id=alert_id,
        analyst_name="Blockchain-Verifier",
        action="INTEGRITY_VERIFIED",
        previous_status=alert.investigation_status,
        new_status=alert.investigation_status,
        notes=f"Integrity check returned {result['status']}: {result['message']}",
    )
    db.add(inv)
    db.commit()

    await ws_manager.broadcast(
        {
            "type": "INTEGRITY_RESULT",
            "alert_id": alert_id,
            "result": result,
        }
    )
    return {"alert_id": alert_id, **result}


@router.post("/api/blockchain/tamper-test/{alert_id}")
async def tamper_test_alert(
    alert_id: str, payload: TamperTestRequest, db: Session = Depends(get_db)
):
    """Controlled tampering demonstration: mutates PostgreSQL alert record WITHOUT touching Ethereum."""
    alert = db.query(SecurityAlert).filter(SecurityAlert.alert_id == alert_id).first()
    if not alert:
        raise HTTPException(status_code=404, detail=f"Alert {alert_id} not found")

    old_severity = alert.severity
    old_risk = alert.risk_level

    target_sev = payload.new_severity or ("LOW" if old_severity != "LOW" else "CRITICAL")
    target_risk = payload.new_risk_level or target_sev
    alert.severity = target_sev
    alert.risk_level = target_risk
    alert.risk_score = 12.5 if target_risk == "LOW" else 95.0
    if payload.new_description:
        alert.description = payload.new_description
    else:
        alert.description = f"[TAMPERED IN TEST] {alert.description}"

    recalculated_hash = compute_alert_sha256(
        {
            "alert_id": alert.alert_id,
            "timestamp_iso": alert.timestamp_iso,
            "attack_category": alert.attack_category,
            "src_ip": alert.src_ip,
            "src_port": alert.src_port,
            "dst_ip": alert.dst_ip,
            "dst_port": alert.dst_port,
            "protocol": alert.protocol,
            "confidence_score": alert.confidence_score,
            "risk_score": alert.risk_score,
            "risk_level": alert.risk_level,
            "severity": alert.severity,
            "description": alert.description,
        }
    )

    inv = AnalystInvestigation(
        alert_id=alert_id,
        analyst_name=payload.analyst_name,
        action="CONTROLLED_TAMPER_TEST",
        previous_status=alert.investigation_status,
        new_status=alert.investigation_status,
        notes=(
            f"Controlled database tampering demo: severity changed {old_severity}->{target_sev}, "
            f"risk_level {old_risk}->{target_risk}. Blockchain record left untouched."
        ),
    )
    db.add(inv)
    db.commit()

    return {
        "alert_id": alert_id,
        "message": "Controlled tampering applied to PostgreSQL record. Click Verify Integrity to inspect mismatch.",
        "original_sha256_hash": alert.original_sha256_hash,
        "recalculated_sha256_hash": recalculated_hash,
        "hashes_match": alert.original_sha256_hash == recalculated_hash,
    }


@router.get("/api/analytics")
def get_analytics(db: Session = Depends(get_db)):
    summary = compute_dashboard_summary(db)
    model_metrics = detector.get_model_metrics() if detector.loaded else {}

    alerts = db.query(SecurityAlert).order_by(SecurityAlert.created_at.asc()).all()
    daily_buckets = {}
    for a in alerts:
        day_key = a.timestamp_iso[:10]
        if day_key not in daily_buckets:
            daily_buckets[day_key] = {
                "date": day_key,
                "total": 0,
                "CRITICAL": 0,
                "HIGH": 0,
                "MEDIUM": 0,
                "LOW": 0,
            }
        daily_buckets[day_key]["total"] += 1
        daily_buckets[day_key][a.risk_level] = daily_buckets[day_key].get(a.risk_level, 0) + 1

    return {
        "summary": summary,
        "daily_trends": list(daily_buckets.values()),
        "model_evaluation": model_metrics,
        "blockchain": blockchain_service.get_status(),
    }


@router.get("/api/reports/export")
def export_alerts_csv(db: Session = Depends(get_db)):
    alerts = (
        db.query(SecurityAlert)
        .options(joinedload(SecurityAlert.blockchain_txs))
        .order_by(desc(SecurityAlert.created_at))
        .all()
    )

    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(
        [
            "alert_id",
            "timestamp",
            "attack_category",
            "evidence_source",
            "src_ip",
            "src_port",
            "dst_ip",
            "dst_port",
            "dst_asset_name",
            "protocol",
            "confidence_score",
            "risk_score",
            "risk_level",
            "investigation_status",
            "original_sha256_hash",
            "integrity_status",
            "blockchain_tx_hash",
            "block_number",
        ]
    )

    for a in alerts:
        latest_tx = (
            sorted(a.blockchain_txs, key=lambda t: t.id, reverse=True)[0]
            if a.blockchain_txs
            else None
        )
        writer.writerow(
            [
                a.alert_id,
                a.timestamp_iso,
                a.attack_category,
                a.evidence_source,
                a.src_ip,
                a.src_port,
                a.dst_ip,
                a.dst_port,
                a.dst_asset_name,
                a.protocol,
                a.confidence_score,
                a.risk_score,
                a.risk_level,
                a.investigation_status,
                a.original_sha256_hash,
                a.last_integrity_status,
                latest_tx.tx_hash if latest_tx else "",
                latest_tx.block_number if latest_tx else "",
            ]
        )

    output.seek(0)
    filename = f"cybershield_security_report_{datetime.now(timezone.utc).strftime('%Y%m%d_%H%M%S')}.csv"
    return StreamingResponse(
        iter([output.getvalue()]),
        media_type="text/csv",
        headers={"Content-Disposition": f"attachment; filename={filename}"},
    )


@router.websocket("/ws/live")
async def websocket_live_stream(websocket: WebSocket):
    await ws_manager.connect(websocket)
    try:
        await websocket.send_json(
            {
                "type": "CONNECTED",
                "simulator": simulator.get_status(),
                "sensor": sensor_runner.get_status(),
                "blockchain": blockchain_service.get_status(),
            }
        )
        while True:
            await websocket.receive_text()
    except WebSocketDisconnect:
        ws_manager.disconnect(websocket)
    except Exception:
        ws_manager.disconnect(websocket)
