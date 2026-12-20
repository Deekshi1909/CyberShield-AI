"""Live end-to-end verification script against running FastAPI + PostgreSQL + Hardhat."""

from __future__ import annotations

import asyncio
import json
import sys

import httpx
import websockets


API = "http://127.0.0.1:8000"
WS = "ws://127.0.0.1:8000/ws/live"


async def main() -> None:
    async with httpx.AsyncClient(base_url=API, timeout=30.0) as client:
        # 1. Health check
        r = await client.get("/api/health")
        r.raise_for_status()
        health = r.json()
        print("1. Health:", json.dumps(health))
        assert health["database_connected"] is True, "PostgreSQL not connected"
        assert health["ml_model_loaded"] is True, "ML model not loaded"
        assert health["blockchain"]["connected"] is True, "Hardhat node not connected"

        # 2. WebSocket + Simulator Start + Live Event
        async with websockets.connect(WS) as ws:
            hello = json.loads(await asyncio.wait_for(ws.recv(), timeout=5))
            assert hello["type"] == "CONNECTED"
            print("2. WebSocket CONNECTED")

            # Generate specific scenarios to guarantee all 5 classes + correlation
            for scenario in ["PORT SCAN", "BRUTE FORCE", "SQL INJECTION", "DOS", "BENIGN"]:
                res = await client.post("/api/simulator/generate-once", json={"scenario": scenario})
                res.raise_for_status()

            # Verify live WebSocket receives events
            received_types = []
            for _ in range(5):
                msg = json.loads(await asyncio.wait_for(ws.recv(), timeout=5))
                received_types.append(msg["type"])
            print("3. WebSocket events received:", received_types)
            assert "LIVE_EVENT" in received_types

            # Start continuous simulator briefly and observe automatic WebSocket push
            await client.post("/api/simulator/config", json={"interval_seconds": 1.5, "attack_probability": 0.5})
            await client.post("/api/simulator/start")
            auto_msg = json.loads(await asyncio.wait_for(ws.recv(), timeout=6))
            print("4. Continuous simulation auto-event:", auto_msg["type"])
            await client.post("/api/simulator/stop")

        # 3. Alerts, SHAP, Correlation
        alerts_res = (await client.get("/api/alerts?limit=20")).json()
        alerts = alerts_res["items"]
        assert len(alerts) >= 4, f"Expected >=4 alerts, got {len(alerts)}"
        target_alert = alerts[0]
        alert_id = target_alert["alert_id"]
        print(f"5. Inspecting alert {alert_id}: {target_alert['attack_category']} | Risk={target_alert['risk_level']}")
        assert target_alert["explanation"]["top_features"], "Missing SHAP explanation"
        assert target_alert["blockchain"]["tx_hash"], "Missing Ethereum tx_hash"

        corr_res = (await client.get("/api/correlations")).json()
        assert len(corr_res["items"]) >= 1, "Expected correlation records"
        print(f"6. Correlations count: {len(corr_res['items'])}")

        # 4. Verify Integrity -> VERIFIED
        ver1 = (await client.post(f"/api/blockchain/verify/{alert_id}")).json()
        print("7. Verify before tamper:", ver1["status"])
        assert ver1["status"] == "VERIFIED", f"Expected VERIFIED, got {ver1}"

        # 5. Controlled Tamper Test -> TAMPERED
        tamper = (await client.post(f"/api/blockchain/tamper-test/{alert_id}", json={})).json()
        assert tamper["hashes_match"] is False
        ver2 = (await client.post(f"/api/blockchain/verify/{alert_id}")).json()
        print("8. Verify after tamper:", ver2["status"])
        assert ver2["status"] == "TAMPERED", f"Expected TAMPERED, got {ver2}"

        # 6. Analytics & CSV Export
        analytics = (await client.get("/api/analytics")).json()
        assert analytics["model_evaluation"]["models"]["random_forest"]["accuracy"] > 0.99
        csv_res = await client.get("/api/reports/export")
        assert csv_res.status_code == 200
        assert "alert_id,timestamp,attack_category" in csv_res.text
        print("9. Analytics & CSV Export verified!")

        print("ALL E2E CHECKS PASSED SUCCESSFULLY!")


if __name__ == "__main__":
    try:
        asyncio.run(main())
    except Exception as exc:
        print("E2E FAILED:", exc, file=sys.stderr)
        sys.exit(1)
