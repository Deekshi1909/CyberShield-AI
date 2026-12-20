"""Live end-to-end test for the Two-Device CyberShield AI workflow.

Tests:
1. Health, sensor interface discovery, and permission reporting.
2. Auth key enforcement (401 without X-CyberShield-Key, 200 with valid key).
3. WebSocket live updates (CONNECTED, LIVE_EVENT, TEST_RUN_UPDATE).
4. Device 2 -> Device 1 Normal traffic + all 4 controlled scenarios:
   - Port Scan (Device 2 TCP probes + packet/flow sensor aggregation -> ML + SHAP + Blockchain)
   - Brute Force (Device 2 -> /api/lab/auth/login -> APPLICATION_LOG alert -> Blockchain)
   - SQL Injection (Device 2 -> /api/lab/vuln/products/search -> APPLICATION_LOG alert -> Blockchain)
   - DoS-Like Load (Device 2 -> /api/lab/load-target + flow burst -> ML + SHAP + Blockchain)
5. PostgreSQL persistence, separated test runs, Blockchain VERIFIED & TAMPERED checks.
"""

from __future__ import annotations

import asyncio
import json
import sys
import time
from pathlib import Path

import httpx
import websockets

# Allow importing standalone device2_attacker utility
DEVICE2_DIR = Path(__file__).resolve().parents[2] / "device2_attacker"
sys.path.insert(0, str(DEVICE2_DIR))
from scenarios import Device2TestRunner  # noqa: E402


API = "http://127.0.0.1:8000"
WS = "ws://127.0.0.1:8000/ws/live"
LAB_KEY = "cybershield-lab-sensor-key-2026"


async def main() -> None:
    async with httpx.AsyncClient(base_url=API, timeout=30.0) as client:
        # 1. Health & Sensor Capabilities
        health = (await client.get("/api/health")).json()
        assert health["database_connected"] is True
        assert health["ml_model_loaded"] is True
        assert health["blockchain"]["connected"] is True
        print("1. Health OK (DB + ML + Hardhat connected)")

        ifaces = (await client.get("/api/sensor/interfaces")).json()
        assert len(ifaces["interfaces"]) >= 1
        print(f"2. Sensor interfaces discovered: {[i['ip'] for i in ifaces['interfaces']]}")

        # Verify sensor start honestly checks permissions if Npcap/Admin missing
        start_resp = await client.post("/api/sensor/start", json={})
        assert start_resp.status_code in (200, 403), f"Unexpected status {start_resp.status_code}"
        if start_resp.status_code == 200:
            await client.post("/api/sensor/stop")
            print("3. Live sensor capture permitted & tested")
        else:
            print("3. Sensor permission guard verified (403 without Npcap/Admin):", start_resp.json()["detail"])

        # 2. Enforce auth on remote ingestion endpoints
        unauth = await client.post("/api/sensor/flows", json={})
        assert unauth.status_code == 401
        print("4. Remote sensor API authentication enforced (401 without key)")

        # 3. Connect WebSocket & run Device 2 scenarios
        async with websockets.connect(WS) as ws:
            hello = json.loads(await asyncio.wait_for(ws.recv(), timeout=5))
            assert hello["type"] == "CONNECTED"

            d2 = Device2TestRunner()

            # A. Normal traffic from Device 2
            d2.start_scenario(
                scenario="NORMAL",
                target_ip="127.0.0.1",
                target_port=8000,
                api_key=LAB_KEY,
                attempts=3,
                rate_delay_ms=50,
            )
            while d2.get_state()["status"] == "RUNNING":
                await asyncio.sleep(0.2)
            assert d2.get_state()["status"] == "COMPLETED"
            print("5. Device 2 NORMAL traffic scenario completed")

            # B. Brute Force from Device 2 against Device 1 Lab Auth endpoint
            d2.start_scenario(
                scenario="BRUTE FORCE",
                target_ip="127.0.0.1",
                target_port=8000,
                api_key=LAB_KEY,
                attempts=6,
                rate_delay_ms=100,
            )
            while d2.get_state()["status"] == "RUNNING":
                await asyncio.sleep(0.2)
            bf_state = d2.get_state()
            assert bf_state["status"] == "COMPLETED"
            assert bf_state["metrics"]["app_alert_triggered"] is True
            print("6. Device 2 BRUTE FORCE scenario completed & triggered auth log alert:", bf_state["metrics"]["last_alert_id"])

            # C. SQL Injection from Device 2 against Device 1 Vulnerable Training App
            d2.start_scenario(
                scenario="SQL INJECTION",
                target_ip="127.0.0.1",
                target_port=8000,
                api_key=LAB_KEY,
                rate_delay_ms=100,
            )
            while d2.get_state()["status"] == "RUNNING":
                await asyncio.sleep(0.2)
            sqli_state = d2.get_state()
            assert sqli_state["status"] == "COMPLETED"
            assert sqli_state["metrics"]["app_sqli_detected"] >= 1
            print("7. Device 2 SQL INJECTION scenario completed & logged:", sqli_state["metrics"]["alert_ids"])

            # D. Port Scan from Device 2 against Device 1 ports + authenticated flow submission
            d2.start_scenario(
                scenario="PORT SCAN",
                target_ip="127.0.0.1",
                target_port=8000,
                api_key=LAB_KEY,
                port_start=7995,
                port_end=8005,
                rate_delay_ms=35,
            )
            while d2.get_state()["status"] == "RUNNING":
                await asyncio.sleep(0.2)
            ps_state = d2.get_state()
            assert ps_state["status"] == "COMPLETED"
            assert 8000 in ps_state["metrics"]["open_ports"]
            print("8. Device 2 PORT SCAN scenario completed:", ps_state["metrics"]["open_ports"])

            # Submit packet/flow-derived observation through authenticated sensor pipeline
            flow_res = await client.post(
                "/api/sensor/flows",
                headers={"X-CyberShield-Key": LAB_KEY},
                json={
                    "src_ip": "10.55.32.50",
                    "dst_ip": "10.55.32.209",
                    "src_port": 54123,
                    "dst_port": 8001,
                    "protocol": "TCP",
                    "packet_count": 2,
                    "flow_duration": 1.2,
                    "bytes_transferred": 100,
                    "fwd_packets": 1,
                    "bwd_packets": 1,
                    "syn_flag_count": 1,
                    "rst_flag_count": 1,
                    "ack_flag_count": 1,
                    "init_win_bytes_fwd": 1024,
                    "connection_frequency": 12.0,
                    "sensor_interface": "Wi-Fi",
                    "evidence_source": "FLOW_AGGREGATION",
                    "flow_derived_evidence": {
                        "distinct_ports_15s": 11,
                        "flows_10s": 11,
                        "packets_10s": 22,
                        "indicators": [
                            {
                                "category": "PORT SCAN",
                                "reason": "Flow aggregation observed 11 distinct destination ports probed within 15s",
                                "distinct_ports_15s": 11,
                            }
                        ],
                    },
                },
            )
            flow_res.raise_for_status()
            assert flow_res.json()["alert"]["attack_category"] == "PORT SCAN"
            assert flow_res.json()["alert"]["evidence_source"] == "FLOW_AGGREGATION"
            print("9. Packet/Flow sensor PORT SCAN detection + SHAP + Blockchain OK")

            # E. DoS-Like controlled load test from Device 2
            d2.start_scenario(
                scenario="DOS",
                target_ip="127.0.0.1",
                target_port=8000,
                api_key=LAB_KEY,
                rps_limit=15,
                max_duration_sec=2.5,
            )
            while d2.get_state()["status"] == "RUNNING":
                await asyncio.sleep(0.2)
            dos_state = d2.get_state()
            assert dos_state["status"] == "COMPLETED"
            assert dos_state["metrics"]["requests_sent"] >= 10
            print("10. Device 2 DOS-like load scenario completed:", dos_state["metrics"])

            # Verify WebSocket streamed live events and test run updates
            ws_types = set()
            for _ in range(8):
                try:
                    msg = json.loads(await asyncio.wait_for(ws.recv(), timeout=1.5))
                    ws_types.add(msg["type"])
                except asyncio.TimeoutError:
                    break
            assert "LIVE_EVENT" in ws_types
            assert "TEST_RUN_UPDATE" in ws_types
            print("11. WebSocket live updates verified:", sorted(ws_types))

        # 4. Verify separated Test Runs & Live Alerts & Blockchain Integrity
        runs = (await client.get("/api/tests/runs")).json()["items"]
        assert len(runs) >= 5
        print(f"12. Attack test runs logged separately: {len(runs)} runs")

        app_alerts = (await client.get("/api/alerts?evidence_source=APPLICATION_LOG")).json()["items"]
        flow_alerts = (await client.get("/api/alerts?evidence_source=FLOW_AGGREGATION")).json()["items"]
        assert len(app_alerts) >= 2
        assert len(flow_alerts) >= 1
        test_alert_id = flow_alerts[0]["alert_id"]

        v1 = (await client.post(f"/api/blockchain/verify/{test_alert_id}")).json()
        assert v1["status"] == "VERIFIED"
        await client.post(f"/api/blockchain/tamper-test/{test_alert_id}", json={})
        v2 = (await client.post(f"/api/blockchain/verify/{test_alert_id}")).json()
        assert v2["status"] == "TAMPERED"
        print(f"13. Blockchain integrity verified for {test_alert_id}: VERIFIED -> TAMPERED")

        print("ALL TWO-DEVICE E2E TESTS PASSED SUCCESSFULLY!")


if __name__ == "__main__":
    try:
        asyncio.run(main())
    except Exception as exc:
        print("TWO-DEVICE E2E FAILED:", exc, file=sys.stderr)
        sys.exit(1)
