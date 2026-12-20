"""Termux-friendly interactive runner for Android Mobile (Device 2).

Uses only Python 3 standard library. Connects over Android Mobile Hotspot to
Device 1 (Windows laptop running CyberShield AI) using Device 1's actual LAN IPv4.
"""

from __future__ import annotations

import argparse
import json
import sys
import time
import urllib.request

from scenarios import runner, validate_private_target_ip


def test_connectivity(target_ip: str, target_port: int) -> bool:
    url = f"http://{target_ip}:{target_port}/api/lab/info"
    print(f"\n[Connectivity] Checking {url} ...")
    try:
        with urllib.request.urlopen(url, timeout=5) as resp:
            data = json.loads(resp.read().decode("utf-8"))
            print(
                f"[Connectivity] OK (HTTP {resp.status}) | "
                f"Device 2 seen as: {data.get('client_ip')}"
            )
            return True
    except Exception as exc:
        print(f"[Connectivity] FAILED: {exc}")
        print(
            "  Check: 1) Laptop is connected to Android hotspot, "
            "2) FastAPI is running on 0.0.0.0:8000, "
            "3) Windows Firewall allows TCP 8000 on Private profile."
        )
        return False


def run_and_wait(
    *,
    scenario: str,
    target_ip: str,
    target_port: int,
    api_key: str,
    **kwargs,
) -> None:
    runner.start_scenario(
        scenario=scenario,
        target_ip=target_ip,
        target_port=target_port,
        api_key=api_key,
        **kwargs,
    )
    last_log_idx = 0
    try:
        while True:
            st = runner.get_state()
            logs = st.get("logs", [])
            while last_log_idx < len(logs):
                print(" ", logs[last_log_idx])
                last_log_idx += 1
            if st["status"] != "RUNNING":
                print(f"\n[Result] {st['scenario']} -> {st['status']}: {st['summary']}")
                if st.get("metrics"):
                    print("[Metrics]", json.dumps(st["metrics"]))
                break
            time.sleep(0.3)
    except KeyboardInterrupt:
        print("\n[Interrupted] Stopping active test...")
        runner.stop()


def main() -> None:
    parser = argparse.ArgumentParser(
        description="CyberShield AI — Android Termux Device 2 Test Runner"
    )
    parser.add_argument("--target-ip", help="Device 1 laptop LAN IPv4 address (from ipconfig)")
    parser.add_argument("--target-port", type=int, default=8000)
    parser.add_argument("--api-key", default="cybershield-lab-sensor-key-2026")
    args = parser.parse_args()

    print("=== CyberShield AI — Android Mobile (Device 2) ===")
    raw_ip = args.target_ip or input("Enter Device 1 (Windows Laptop) LAN IPv4 address: ").strip()
    try:
        target_ip = validate_private_target_ip(raw_ip)
    except Exception as exc:
        print(f"Error: {exc}", file=sys.stderr)
        sys.exit(1)

    target_port = args.target_port
    api_key = args.api_key

    while True:
        print("\nSelect Controlled Test Scenario:")
        print("  1. Test Connectivity (/api/lab/info)")
        print("  2. Normal Baseline Traffic")
        print("  3. Port Scanning (Controlled TCP port range)")
        print("  4. Brute Force (Dummy auth failures -> /api/lab/auth/login)")
        print("  5. SQL Injection (Harmless test payloads -> /api/lab/vuln/products/search)")
        print("  6. DoS-Like Traffic (Rate-limited burst -> /api/lab/load-target)")
        print("  0. Exit")

        choice = input("\nChoice [0-6]: ").strip()
        if choice == "0":
            break
        elif choice == "1":
            test_connectivity(target_ip, target_port)
        elif choice == "2":
            run_and_wait(
                scenario="NORMAL",
                target_ip=target_ip,
                target_port=target_port,
                api_key=api_key,
                attempts=5,
                rate_delay_ms=150,
            )
        elif choice == "3":
            run_and_wait(
                scenario="PORT SCAN",
                target_ip=target_ip,
                target_port=target_port,
                api_key=api_key,
                port_start=7990,
                port_end=8015,
                rate_delay_ms=60,
                max_duration_sec=15.0,
            )
        elif choice == "4":
            run_and_wait(
                scenario="BRUTE FORCE",
                target_ip=target_ip,
                target_port=target_port,
                api_key=api_key,
                attempts=7,
                rate_delay_ms=150,
                max_duration_sec=15.0,
            )
        elif choice == "5":
            run_and_wait(
                scenario="SQL INJECTION",
                target_ip=target_ip,
                target_port=target_port,
                api_key=api_key,
                rate_delay_ms=200,
            )
        elif choice == "6":
            run_and_wait(
                scenario="DOS",
                target_ip=target_ip,
                target_port=target_port,
                api_key=api_key,
                rps_limit=12.0,
                max_duration_sec=5.0,
            )
        else:
            print("Invalid choice. Enter 0-6.")


if __name__ == "__main__":
    main()
