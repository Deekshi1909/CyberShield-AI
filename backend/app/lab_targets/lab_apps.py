"""Device 1 authorized local lab target services (Brute Force, SQLi training app, Load target).

All targets run strictly in isolated sandboxes (dummy auth account, isolated in-memory SQLite
product catalog) and reject non-private/non-loopback source IPs. Never touches PostgreSQL
user tables or real credentials.
"""

from __future__ import annotations

import ipaddress
import re
import sqlite3
import threading
import time
import uuid
from collections import defaultdict, deque
from datetime import datetime, timezone
from typing import Any, Deque, Dict, List, Optional

logger_name = "cybershield.lab_targets"

# Dummy lab account (explicitly synthetic, non-production)
DUMMY_LAB_USERS = {
    "lab_student": "CyberShieldLab#2026",
    "soc_demo": "DemoPass!99",
}

SQLI_PATTERNS = [
    (re.compile(r"(\bor\b|\band\b)\s+['\"]?\d+['\"]?\s*=\s*['\"]?\d+['\"]?", re.I), "Boolean tautology (OR/AND x=x)"),
    (re.compile(r"union\s+(all\s+)?select", re.I), "UNION SELECT injection"),
    (re.compile(r"['\"];\s*(select|drop|insert|update|delete)", re.I), "Stacked SQL statement"),
    (re.compile(r"(--|#|/\*)", re.I), "SQL comment delimiter"),
    (re.compile(r"sleep\s*\(|benchmark\s*\(", re.I), "Time-based SQL probe"),
]


def is_authorized_lab_ip(ip_str: str) -> bool:
    try:
        ip = ipaddress.ip_address(ip_str)
        return ip.is_loopback or ip.is_private
    except ValueError:
        return False


class LabTargetManager:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._failed_logins: Dict[str, Deque[float]] = defaultdict(deque)
        self._auth_logs: Deque[Dict[str, Any]] = deque(maxlen=200)
        self._http_sqli_logs: Deque[Dict[str, Any]] = deque(maxlen=200)
        self._load_hits: Deque[float] = deque(maxlen=2000)

        # Isolated in-memory SQLite database for the deliberately vulnerable training catalog
        self._conn = sqlite3.connect(":memory:", check_same_thread=False)
        self._init_sandbox_db()

    def _init_sandbox_db(self) -> None:
        cur = self._conn.cursor()
        cur.execute(
            "CREATE TABLE IF NOT EXISTS products (id INTEGER PRIMARY KEY, sku TEXT, name TEXT, category TEXT, price REAL)"
        )
        cur.executemany(
            "INSERT INTO products (id, sku, name, category, price) VALUES (?, ?, ?, ?, ?)",
            [
                (1, "FW-100", "Enterprise Firewall Appliance", "Network Security", 1299.0),
                (2, "IDS-200", "Packet Inspection Probe", "Monitoring", 849.0),
                (3, "HSM-300", "Cryptographic Signing Module", "Cryptography", 2150.0),
                (4, "SOC-400", "SIEM Log Collector License", "Analytics", 499.0),
            ],
        )
        self._conn.commit()

    def handle_login(self, src_ip: str, dst_ip: str, dst_port: int, username: str, password: str) -> Dict[str, Any]:
        now = time.time()
        ts_iso = datetime.fromtimestamp(now, tz=timezone.utc).isoformat()
        expected = DUMMY_LAB_USERS.get(username)
        success = expected is not None and expected == password

        event_payload: Optional[Dict[str, Any]] = None
        with self._lock:
            dq = self._failed_logins[src_ip]
            cutoff = now - 60.0
            while dq and dq[0] < cutoff:
                dq.popleft()

            if not success:
                dq.append(now)

            fail_count = len(dq)
            log_entry = {
                "event_id": f"AUTH-{uuid.uuid4().hex[:10].upper()}",
                "timestamp": ts_iso,
                "src_ip": src_ip,
                "username": username,
                "success": success,
                "recent_failures_60s": fail_count,
            }
            self._auth_logs.appendleft(log_entry)

            if not success and fail_count >= 5:
                event_payload = {
                    "event_id": log_entry["event_id"],
                    "timestamp": ts_iso,
                    "attack_category": "BRUTE FORCE",
                    "evidence_source": "APPLICATION_LOG",
                    "src_ip": src_ip,
                    "src_port": 0,
                    "dst_ip": dst_ip,
                    "dst_port": dst_port,
                    "protocol": "HTTP",
                    "failed_login_count": fail_count,
                    "username": username,
                    "reason": (
                        f"Authentication service logged {fail_count} failed login attempts "
                        f"for user '{username}' from {src_ip} within 60s."
                    ),
                }

        return {
            "authenticated": success,
            "username": username,
            "recent_failures_60s": fail_count,
            "security_event": event_payload,
        }

    def handle_vuln_search(
        self, src_ip: str, dst_ip: str, dst_port: int, query: str
    ) -> Dict[str, Any]:
        now = time.time()
        ts_iso = datetime.fromtimestamp(now, tz=timezone.utc).isoformat()

        matched_rules: List[str] = []
        for pattern, label in SQLI_PATTERNS:
            if pattern.search(query or ""):
                matched_rules.append(label)

        # Intentionally vulnerable string interpolation inside isolated read-only dummy SQLite table
        # Wrapped cleanly to return rows or syntax error info without crashing FastAPI
        rows: List[Dict[str, Any]] = []
        sql_error: Optional[str] = None
        unsafe_sql = f"SELECT id, sku, name, category, price FROM products WHERE name LIKE '%{query}%'"
        with self._lock:
            try:
                cur = self._conn.cursor()
                cur.execute(unsafe_sql)
                rows = [
                    {"id": r[0], "sku": r[1], "name": r[2], "category": r[3], "price": r[4]}
                    for r in cur.fetchall()
                ]
            except sqlite3.Error as exc:
                sql_error = str(exc)

            log_entry = {
                "event_id": f"SQLI-{uuid.uuid4().hex[:10].upper()}",
                "timestamp": ts_iso,
                "src_ip": src_ip,
                "query": query[:200],
                "matched_rules": matched_rules,
                "sql_error": sql_error,
                "rows_returned": len(rows),
            }
            self._http_sqli_logs.appendleft(log_entry)

        event_payload: Optional[Dict[str, Any]] = None
        if matched_rules or sql_error:
            event_payload = {
                "event_id": log_entry["event_id"],
                "timestamp": ts_iso,
                "attack_category": "SQL INJECTION",
                "evidence_source": "APPLICATION_LOG",
                "src_ip": src_ip,
                "src_port": 0,
                "dst_ip": dst_ip,
                "dst_port": dst_port,
                "protocol": "HTTP",
                "query": query[:200],
                "matched_rules": matched_rules or ["SQL syntax anomaly triggered"],
                "reason": (
                    f"Lab web app HTTP request from {src_ip} contained SQL injection indicator(s): "
                    f"{', '.join(matched_rules) if matched_rules else sql_error}."
                ),
            }

        return {
            "query": query,
            "results": rows,
            "sql_error": sql_error,
            "sqli_detected": bool(event_payload),
            "matched_rules": matched_rules,
            "security_event": event_payload,
        }

    def record_load_hit(self) -> Dict[str, Any]:
        now = time.time()
        with self._lock:
            self._load_hits.append(now)
            cutoff = now - 10.0
            recent = sum(1 for t in self._load_hits if t >= cutoff)
        return {
            "status": "ok",
            "endpoint": "lab_load_target",
            "recent_hits_10s": recent,
            "timestamp": datetime.fromtimestamp(now, tz=timezone.utc).isoformat(),
        }

    def get_recent_logs(self) -> Dict[str, Any]:
        with self._lock:
            return {
                "auth_logs": list(self._auth_logs)[:50],
                "sqli_logs": list(self._http_sqli_logs)[:50],
            }


lab_targets = LabTargetManager()
