"""Controlled, authorized lab traffic & attack-test scenarios for Device 2.

Safety guards:
- Target IP must be a private RFC1918 LAN IP or loopback (public targets rejected).
- Strict caps on port count, authentication attempts, request rate, and duration.
- Uses only dummy non-production credentials and harmless SQLi educational payloads.
"""

from __future__ import annotations

import ipaddress
import json
import socket
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional


SAFE_SQLI_PAYLOADS = [
    "Firewall",  # harmless baseline check first or skipped in attack mode
    "' OR '1'='1",
    "Firewall' OR 1=1 --",
    "' UNION SELECT 1,'SKU','Injected','Test',0 --",
    "admin' /*",
]

DUMMY_PASSWORDS = [
    "wrongpass1",
    "test1234",
    "password00",
    "admin123",
    "letmein99",
    "qwerty2026",
    "labfail01",
    "labfail02",
    "labfail03",
    "labfail04",
]


def validate_private_target_ip(ip_str: str) -> str:
    try:
        addr = ipaddress.ip_address(ip_str.strip())
    except ValueError as exc:
        raise ValueError(f"Invalid target IP address: {ip_str}") from exc
    if not (addr.is_private or addr.is_loopback):
        raise PermissionError(
            f"Safety block: Target IP {ip_str} is public. Only private LAN or loopback IPs are permitted."
        )
    return str(addr)


@dataclass
class TestExecutionState:
    test_id: Optional[str] = None
    scenario: str = "IDLE"
    target_ip: str = ""
    target_port: int = 8000
    status: str = "IDLE"  # IDLE, RUNNING, COMPLETED, STOPPED, FAILED
    started_at: Optional[str] = None
    completed_at: Optional[str] = None
    summary: str = ""
    metrics: Dict[str, Any] = field(default_factory=dict)
    logs: List[str] = field(default_factory=list)


class Device2TestRunner:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._stop_event = threading.Event()
        self._thread: Optional[threading.Thread] = None
        self.state = TestExecutionState()

    def _log(self, msg: str) -> None:
        ts = datetime.now(timezone.utc).strftime("%H:%M:%S")
        line = f"[{ts}] {msg}"
        with self._lock:
            self.state.logs.append(line)
            if len(self.state.logs) > 200:
                self.state.logs = self.state.logs[-200:]

    def _report_to_device1(
        self, target_ip: str, target_port: int, api_key: Optional[str]
    ) -> None:
        if not api_key:
            return
        with self._lock:
            payload = {
                "test_id": self.state.test_id,
                "scenario": self.state.scenario,
                "source_device": f"Device-2 ({socket.gethostname()})",
                "target_ip": target_ip,
                "target_port": target_port,
                "status": self.state.status,
                "summary": self.state.summary,
                "metrics": self.state.metrics,
            }
        try:
            url = f"http://{target_ip}:{target_port}/api/tests/runs"
            req = urllib.request.Request(
                url,
                data=json.dumps(payload).encode("utf-8"),
                headers={
                    "Content-Type": "application/json",
                    "X-CyberShield-Key": api_key,
                },
                method="POST",
            )
            with urllib.request.urlopen(req, timeout=4) as resp:
                resp.read()
        except Exception as exc:
            self._log(f"Note: could not post status to Device 1 test panel ({exc})")

    def start_scenario(
        self,
        *,
        scenario: str,
        target_ip: str,
        target_port: int = 8000,
        api_key: Optional[str] = None,
        max_duration_sec: float = 15.0,
        port_start: int = 7990,
        port_end: int = 8015,
        rate_delay_ms: int = 80,
        attempts: int = 7,
        rps_limit: float = 10.0,
    ) -> Dict[str, Any]:
        safe_ip = validate_private_target_ip(target_ip)
        scenario_norm = scenario.strip().upper()
        if scenario_norm not in ("NORMAL", "PORT SCAN", "BRUTE FORCE", "SQL INJECTION", "DOS"):
            raise ValueError(f"Unsupported scenario: {scenario}")

        with self._lock:
            if self._thread and self._thread.is_alive():
                if self.state.status == "RUNNING":
                    raise RuntimeError("A test scenario is already running. Stop it first.")
                # Thread is finishing final status HTTP post; wait briefly
                prev_thread = self._thread
            else:
                prev_thread = None
        if prev_thread is not None:
            prev_thread.join(timeout=2.0)

        with self._lock:
            if self._thread and self._thread.is_alive():
                raise RuntimeError("A test scenario is already running. Stop it first.")
            self._stop_event.clear()
            self.state = TestExecutionState(
                test_id=f"TST-{uuid.uuid4().hex[:8].upper()}",
                scenario=scenario_norm,
                target_ip=safe_ip,
                target_port=int(target_port),
                status="RUNNING",
                started_at=datetime.now(timezone.utc).isoformat(),
                logs=[],
                metrics={},
            )

        params = {
            "target_ip": safe_ip,
            "target_port": int(target_port),
            "api_key": api_key,
            "max_duration_sec": max(1.0, min(30.0, float(max_duration_sec))),
            "port_start": max(1, int(port_start)),
            "port_end": min(65535, int(port_end)),
            "rate_delay_ms": max(30, min(2000, int(rate_delay_ms))),
            "attempts": max(1, min(25, int(attempts))),
            "rps_limit": max(1.0, min(25.0, float(rps_limit))),
        }

        self._thread = threading.Thread(
            target=self._run_worker, args=(scenario_norm, params), daemon=True
        )
        self._thread.start()
        return self.get_state()

    def stop(self) -> Dict[str, Any]:
        self._stop_event.set()
        if self._thread and self._thread.is_alive():
            self._thread.join(timeout=3.0)
        return self.get_state()

    def get_state(self) -> Dict[str, Any]:
        with self._lock:
            return {
                "test_id": self.state.test_id,
                "scenario": self.state.scenario,
                "target_ip": self.state.target_ip,
                "target_port": self.state.target_port,
                "status": self.state.status,
                "started_at": self.state.started_at,
                "completed_at": self.state.completed_at,
                "summary": self.state.summary,
                "metrics": dict(self.state.metrics),
                "logs": list(self.state.logs),
            }

    def _run_worker(self, scenario: str, p: Dict[str, Any]) -> None:
        target_ip = p["target_ip"]
        target_port = p["target_port"]
        api_key = p["api_key"]
        self._log(f"Starting {scenario} against {target_ip}:{target_port}")
        self._report_to_device1(target_ip, target_port, api_key)

        try:
            if scenario == "NORMAL":
                self._exec_normal(target_ip, target_port, p["attempts"], p["rate_delay_ms"])
            elif scenario == "PORT SCAN":
                self._exec_port_scan(
                    target_ip, p["port_start"], p["port_end"], p["rate_delay_ms"], p["max_duration_sec"]
                )
            elif scenario == "BRUTE FORCE":
                self._exec_brute_force(
                    target_ip, target_port, p["attempts"], p["rate_delay_ms"], p["max_duration_sec"]
                )
            elif scenario == "SQL INJECTION":
                self._exec_sqli(target_ip, target_port, p["rate_delay_ms"])
            elif scenario == "DOS":
                self._exec_dos_like(
                    target_ip, target_port, p["rps_limit"], p["max_duration_sec"]
                )

            final_status = "STOPPED" if self._stop_event.is_set() else "COMPLETED"
            with self._lock:
                if final_status == "STOPPED":
                    self.state.summary = f"{scenario} stopped by operator."
                self.state.completed_at = datetime.now(timezone.utc).isoformat()
                self.state.status = final_status
        except Exception as exc:
            self._log(f"ERROR: {exc}")
            with self._lock:
                self.state.summary = f"{scenario} failed: {exc}"
                self.state.completed_at = datetime.now(timezone.utc).isoformat()
                self.state.status = "FAILED"

        self._report_to_device1(target_ip, target_port, api_key)

    def _http_json(self, url: str, method: str = "GET", body: Optional[Dict] = None) -> tuple[int, str, float]:
        t0 = time.perf_counter()
        data = json.dumps(body).encode("utf-8") if body is not None else None
        headers = {"Content-Type": "application/json"} if body is not None else {}
        req = urllib.request.Request(url, data=data, headers=headers, method=method)
        try:
            with urllib.request.urlopen(req, timeout=4) as resp:
                raw = resp.read().decode("utf-8", errors="ignore")
                return resp.status, raw, (time.perf_counter() - t0) * 1000.0
        except urllib.error.HTTPError as err:
            raw = err.read().decode("utf-8", errors="ignore")
            return err.code, raw, (time.perf_counter() - t0) * 1000.0

    def _exec_normal(self, ip: str, port: int, count: int, delay_ms: int) -> None:
        ok = 0
        for i in range(count):
            if self._stop_event.is_set():
                break
            code, _, ms = self._http_json(f"http://{ip}:{port}/api/lab/load-target")
            if code == 200:
                ok += 1
            self._log(f"Normal request #{i+1} -> HTTP {code} ({ms:.1f} ms)")
            time.sleep(delay_ms / 1000.0)
        with self._lock:
            self.state.metrics = {"requests_sent": ok}
            self.state.summary = f"Sent {ok} normal HTTP requests to {ip}:{port}."

    def _exec_port_scan(
        self, ip: str, port_start: int, port_end: int, delay_ms: int, max_dur: float
    ) -> None:
        # Enforce max 100 ports per scan
        end_p = min(port_end, port_start + 99)
        ports = list(range(port_start, end_p + 1))
        # Always include common service ports in scan mix if room
        t_start = time.time()
        open_ports = []
        closed_ports = []

        for p in ports:
            if self._stop_event.is_set() or (time.time() - t_start) >= max_dur:
                break
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(0.25)
            try:
                res = sock.connect_ex((ip, p))
                if res == 0:
                    open_ports.append(p)
                    self._log(f"TCP probe {ip}:{p} -> OPEN")
                else:
                    closed_ports.append(p)
                    self._log(f"TCP probe {ip}:{p} -> CLOSED/FILTERED")
            finally:
                sock.close()
            time.sleep(delay_ms / 1000.0)

        scanned = len(open_ports) + len(closed_ports)
        with self._lock:
            self.state.metrics = {
                "ports_scanned": scanned,
                "open_ports": open_ports,
                "closed_count": len(closed_ports),
                "duration_sec": round(time.time() - t_start, 2),
            }
            self.state.summary = (
                f"Scanned {scanned} ports on {ip} ({len(open_ports)} open: {open_ports})."
            )

    def _exec_brute_force(
        self, ip: str, port: int, attempts: int, delay_ms: int, max_dur: float
    ) -> None:
        url = f"http://{ip}:{port}/api/lab/auth/login"
        t_start = time.time()
        sent = 0
        alert_triggered = False
        last_alert_id = None

        for i in range(attempts):
            if self._stop_event.is_set() or (time.time() - t_start) >= max_dur:
                break
            pwd = DUMMY_PASSWORDS[i % len(DUMMY_PASSWORDS)]
            code, raw, ms = self._http_json(
                url, method="POST", body={"username": "lab_student", "password": pwd}
            )
            sent += 1
            try:
                parsed = json.loads(raw)
                if parsed.get("alert_triggered"):
                    alert_triggered = True
                    last_alert_id = parsed.get("alert_id")
            except Exception:
                pass
            self._log(f"Login attempt #{sent} (user=lab_student) -> HTTP {code} ({ms:.1f} ms)")
            time.sleep(max(0.1, delay_ms / 1000.0))

        with self._lock:
            self.state.metrics = {
                "attempts_sent": sent,
                "target_username": "lab_student",
                "app_alert_triggered": alert_triggered,
                "last_alert_id": last_alert_id,
            }
            self.state.summary = (
                f"Completed {sent} controlled failed login attempts against {ip}:{port}."
            )

    def _exec_sqli(self, ip: str, port: int, delay_ms: int) -> None:
        payloads = SAFE_SQLI_PAYLOADS[1:]  # SQLi test inputs only
        sent = 0
        detected = 0
        alert_ids = []
        for inj in payloads:
            if self._stop_event.is_set():
                break
            encoded = urllib.parse.quote(inj)
            url = f"http://{ip}:{port}/api/lab/vuln/products/search?q={encoded}"
            code, raw, ms = self._http_json(url)
            sent += 1
            try:
                parsed = json.loads(raw)
                if parsed.get("sqli_detected"):
                    detected += 1
                if parsed.get("alert_id"):
                    alert_ids.append(parsed["alert_id"])
            except Exception:
                pass
            self._log(f"SQLi payload [{inj}] -> HTTP {code} ({ms:.1f} ms)")
            time.sleep(max(0.25, delay_ms / 1000.0))

        with self._lock:
            self.state.metrics = {
                "payloads_sent": sent,
                "app_sqli_detected": detected,
                "alert_ids": alert_ids,
            }
            self.state.summary = (
                f"Sent {sent} harmless SQLi probes to training app ({detected} logged by Device 1)."
            )

    def _exec_dos_like(
        self, ip: str, port: int, rps_limit: float, max_dur: float
    ) -> None:
        # Strict rate limit & max requests ceiling (<= 25 rps, <= 300 total)
        rps = min(25.0, max(1.0, rps_limit))
        dur = min(20.0, max(2.0, max_dur))
        interval = 1.0 / rps
        url = f"http://{ip}:{port}/api/lab/load-target"

        t_start = time.time()
        sent = 0
        success = 0
        bytes_recv = 0
        latencies: List[float] = []

        while not self._stop_event.is_set() and (time.time() - t_start) < dur and sent < 300:
            code, raw, ms = self._http_json(url)
            sent += 1
            if code == 200:
                success += 1
            bytes_recv += len(raw.encode("utf-8"))
            latencies.append(ms)
            if sent % 10 == 0:
                self._log(f"Load test progress: {sent} requests sent (last HTTP {code}, {ms:.1f} ms)")
            time.sleep(interval)

        elapsed = max(0.01, time.time() - t_start)
        avg_lat = round(sum(latencies) / max(len(latencies), 1), 2)
        with self._lock:
            self.state.metrics = {
                "requests_sent": sent,
                "requests_succeeded": success,
                "actual_rps": round(sent / elapsed, 2),
                "avg_response_ms": avg_lat,
                "bytes_received": bytes_recv,
                "duration_sec": round(elapsed, 2),
            }
            self.state.summary = (
                f"Controlled load test completed: {sent} requests in {elapsed:.1f}s "
                f"({round(sent/elapsed, 1)} req/s, avg {avg_lat} ms)."
            )


runner = Device2TestRunner()
