# CyberShield AI

Explainable AI-powered, risk-aware Security Operations Center (SOC) with PostgreSQL persistence, a private Ethereum (Hardhat) blockchain integrity audit ledger, a live **Device 1 Network Intrusion Sensor**, and a **Device 2 Controlled Lab Attack Generator**.

## Key Capabilities

- **Two-Device Real-Time Attack Detection**:
  - **Device 1 (Target & CyberShield AI Server)**: Captures incoming packets via Scapy/Npcap (or Windows Administrator raw socket fallback), aggregates bidirectional flows, evaluates flows with the trained ML + SHAP pipeline, logs application security events (Auth & SQLi training targets), correlates alerts, stores records in PostgreSQL, and hashes alerts onto Ethereum.
  - **Device 2 (Authorized Lab Attack Generator)**: Standalone utility (`device2_attacker/`) targeting Device 1's private LAN IP with 4 controlled scenarios (`PORT SCAN`, `BRUTE FORCE`, `SQL INJECTION`, `DOS`) plus `NORMAL` baseline traffic.
- **Evidence Transparency**: Every record and alert explicitly distinguishes `PACKET_CAPTURE`, `FLOW_AGGREGATION`, `APPLICATION_LOG`, and `SIMULATION`.
- **ML Intrusion Detection Engine**: Trained and evaluated on 26,018 real **CICIDS2017** network flows using **Random Forest** (`99.56%` accuracy) and **XGBoost** (`99.63%` accuracy).
- **Explainable AI (SHAP)**: Real `shap.TreeExplainer` feature attributions (`+SHAP` / `-SHAP`) for ML-evaluated flows.
- **Threat Correlation & Risk Scoring**: Groups potentially related events while keeping model confidence separate from composite risk score (`CRITICAL`, `HIGH`, `MEDIUM`, `LOW`).
- **PostgreSQL + Private Ethereum Audit Ledger**: Hardhat local network (`chainId: 31337`) running `CyberShieldAudit.sol` to store canonical SHA-256 alert hashes immutably and detect tampering (`VERIFIED`, `TAMPERED`, `PENDING`, `ERROR`).

---

## Two-Device Architecture

```text
DEVICE 2 (Authorized Lab Generator)
  └─ device2_attacker/device2_app.py
       ├─ Normal Traffic   ──► HTTP GET /api/lab/load-target
       ├─ Port Scanning    ──► Controlled TCP probes to Device 1 LAN IP
       ├─ Brute Force      ──► POST /api/lab/auth/login (dummy account)
       ├─ SQL Injection    ──► GET /api/lab/vuln/products/search (isolated SQLite)
       └─ DoS-Like Load    ──► Rate-limited GET /api/lab/load-target
              │
              ▼  (Private Lab LAN)
DEVICE 1 (Target + CyberShield AI Server)
  ├─ NetworkPacketSensor (Scapy/Npcap or Admin Raw Socket)
  ├─ BidirectionalFlowAggregator (18 CICIDS2017 features + multi-port/burst heuristics)
  ├─ Lab Target Services (/api/lab/auth/login, /api/lab/vuln/products/search)
  ├─ Existing ML Model (Random Forest) + SHAP + Threat Correlator + Risk Scorer
  ├─ PostgreSQL 18 (7 tables incl. network_traffic_records, security_alerts, attack_test_runs)
  ├─ Hardhat Private Ethereum (CyberShieldAudit.sol)
  └─ React SOC Dashboard (Real-Time Sensor, Attack Testing, Threat Detection, SHAP, Audit)
```

### Important Detection & Model Limitation Notes

- **Encrypted HTTPS / Application Payloads**: Packet capture alone does **not** inspect encrypted HTTPS request bodies; SQL Injection evidence comes from Device 1's cleartext HTTP training web application security logs (`APPLICATION_LOG`).
- **Brute Force Confirmation**: Packet counts alone do **not** confirm failed logins; Brute Force alerts are triggered by Device 1's authentication service logs (`>= 5` failures within 60 seconds).
- **CICIDS2017 Model Behavior on Live LAN Flows**: The existing Random Forest model was trained on CICIDS2017 (which used 2017 CICFlowMeter TCP flags/window patterns). Individual live LAN TCP probes (e.g., single SYN/RST port-scan probes with modern OS TCP windows) may be scored `BENIGN` by the single-flow model. Rather than fabricating predictions, CyberShield AI preserves the true ML score + SHAP output and pairs it with **Flow-Derived Behavioral Aggregation** (`FLOW_AGGREGATION`: e.g., `>= 6` distinct destination ports in 15s for Port Scan, `>= 25` flows/10s for DoS). A future model upgrade could retrain on live captured LAN flows augmented with sliding-window multi-flow features (`distinct_dst_ports_15s`, `flows_per_10s`).

---

## Device 1 Setup (Target & CyberShield AI Server)

### 1. Environment Configuration

Copy `.env.example` to `.env` inside `CyberShield-AI/`:

```powershell
Copy-Item CyberShield-AI\.env.example CyberShield-AI\.env
```

Key variables:
- `BACKEND_HOST=0.0.0.0` (listens on all LAN interfaces so Device 2 can reach Device 1)
- `LAB_API_KEY=cybershield-lab-sensor-key-2026` (authenticates remote sensor/test submissions; **never expose DB or blockchain private keys to Device 2**)

### 2. Packet Capture Driver & Permissions (Windows)

Live packet capture on Windows requires **one** of the following:
1. **Recommended — Install Npcap**: Download and install Npcap from `https://npcap.com/` (during install, keep **"Restrict Npcap driver access to Administrators only"** unchecked if you want non-admin capture, and optionally enable WinPcap API-compatible mode).
2. **Alternative — Run FastAPI as Administrator**: If Npcap is not installed, CyberShield AI automatically falls back to Windows native raw sockets (`SIO_RCVALL`), which requires launching the FastAPI terminal via **Run as Administrator**.

Verify driver/permission status anytime via `GET /api/sensor/interfaces` or the **Real-Time Sensor** tab in the dashboard.

### 3. Find Device 1's LAN IP & Configure Windows Firewall

Find Device 1's private Wi-Fi/Ethernet IPv4 address:

```powershell
ipconfig
```

Look for your active LAN IPv4 address (e.g., `10.55.32.209` or `192.168.137.1`).

Allow inbound lab traffic from your private LAN subnet in **Windows Defender Firewall (Admin PowerShell)**—never expose PostgreSQL (`5432`) or Hardhat (`8545`) externally:

```powershell
# Allow FastAPI + Lab Target HTTP (port 8000) on Private network profile only
New-NetFirewallRule -DisplayName "CyberShield AI Backend (Private Lab)" -Direction Inbound -Protocol TCP -LocalPort 8000 -Profile Private -Action Allow

# Optional: Allow React Dashboard (port 5173) on Private profile
New-NetFirewallRule -DisplayName "CyberShield AI Frontend (Private Lab)" -Direction Inbound -Protocol TCP -LocalPort 5173 -Profile Private -Action Allow
```

### 4. Start Services on Device 1

Use the one-command launcher from the workspace root:

```powershell
powershell -ExecutionPolicy Bypass -File CyberShield-AI\start_cybershield.ps1
```

Or start PostgreSQL, Hardhat, FastAPI (`uvicorn app.main:app --host 0.0.0.0 --port 8000`), and Vite (`npm run dev -- --host 0.0.0.0`) manually.

### 5. Start & Stop the Network Sensor

1. Open `http://127.0.0.1:5173` and click **Real-Time Sensor** in the sidebar.
2. Select Device 1's active LAN interface (e.g., `Wi-Fi — 10.55.32.209`).
3. Leave the BPF capture filter blank (auto-generates `ip host <Device-1-IP> and (tcp or udp)`) or enter a custom filter.
4. Click **Start Sensor Capture** to begin observing real packets, or **Stop Sensor Capture** to flush and stop.

---

## Device 2 Setup (Authorized Attack Generator)

1. Connect Device 2 to the **same private Wi-Fi/LAN** (or Device 1's hotspot) as Device 1.
2. Copy only the `CyberShield-AI/device2_attacker/` folder to Device 2 (uses Python 3.9+ standard library only—no ML, database, or blockchain credentials required).
3. Launch the Device 2 local test console on Device 2:

```powershell
cd device2_attacker
python device2_app.py --host 127.0.0.1 --port 8090
```

4. Open `http://127.0.0.1:8090` on Device 2:
   - Set **Device 1 Target IP** to Device 1's LAN IP (e.g., `10.55.32.209`) and **Target Port** to `8000`.
   - Keep **Lab API Key** matching `LAB_API_KEY` (`cybershield-lab-sensor-key-2026`) to report test run status to Device 1's **Attack Testing** panel.
   - Run scenarios in order: **Normal Traffic**, **Port Scan**, **Brute Force**, **SQL Injection**, and **DoS-Like Load**.

*(CLI alternative on Device 2: `python device2_app.py --cli --scenario "PORT SCAN" --target-ip 10.55.32.209 --target-port 8000`)*

---

## Testing & Verification

Run unit & sensor integration tests:

```powershell
CyberShield-AI\backend\venv\Scripts\python.exe -m pytest -c CyberShield-AI\backend\pytest.ini -v
```

Run the full live end-to-end test suite (PostgreSQL + Hardhat + FastAPI + Simulator + Two-Device Lab Scenarios + WebSockets + Blockchain Integrity):

```powershell
powershell -ExecutionPolicy Bypass -File CyberShield-AI\run_e2e_test.ps1
```

---

## Troubleshooting Packet Capture & Connectivity

- **`Live packet capture requires Npcap or running FastAPI as Administrator`**: Install Npcap (`https://npcap.com/`) or launch the FastAPI terminal as Administrator.
- **Device 2 gets `ConnectionRefusedError` or timeout**: Verify Device 1's FastAPI server is bound to `0.0.0.0:8000`, confirm both devices are on the same private subnet, and verify the Windows Firewall rule allows TCP `8000` on the Private network profile (check that Windows marks your Wi-Fi as **Private**, not Public).
- **Port Scan doesn't trigger an alert**: Ensure the Device 1 sensor is running on the LAN interface receiving Device 2's traffic (not `Loopback`) and at least 6 distinct ports are scanned within 15 seconds.
- **Wi-Fi client isolation**: Some public/campus Wi-Fi routers block device-to-device traffic; use an authorized private lab router or Windows Mobile Hotspot for two-device testing.

---

## Two-Device Demonstration Using Android Mobile Hotspot

This setup uses your **Android phone as Device 2** (providing the Wi-Fi hotspot and generating controlled test traffic via Termux) and your **Windows laptop as Device 1** (connected to the hotspot and running CyberShield AI).

### DEVICE 1 (Windows Laptop)

1. **Enable Android Hotspot & Connect Laptop**:
   - Turn on **Mobile Hotspot** on your Android phone.
   - Connect your Windows laptop to the Android hotspot Wi-Fi network.
2. **Find the Laptop's Actual IPv4 Address** (do not hardcode an example IP):
   ```powershell
   ipconfig
   ```
   Look under **Wireless LAN adapter Wi-Fi** for the `IPv4 Address` assigned by your Android hotspot.
3. **Configure Windows Firewall for the Private Lab Network** (run in **Administrator PowerShell**):
   - First ensure Windows treats the hotspot Wi-Fi as a **Private** network (Settings → Network & internet → Wi-Fi → Properties → Private).
   - Allow inbound TCP port `8000` (FastAPI + Lab Target endpoints) on the Private profile:
     ```powershell
     New-NetFirewallRule -DisplayName "CyberShield AI Backend (Private Lab)" -Direction Inbound -Protocol TCP -LocalPort 8000 -Profile Private -Action Allow
     ```
4. **Start PostgreSQL, Hardhat Blockchain, FastAPI Backend, and React Dashboard**:
   ```powershell
   powershell -ExecutionPolicy Bypass -File CyberShield-AI\start_cybershield.ps1
   ```
   *(The FastAPI backend listens on `0.0.0.0:8000` automatically as configured in `.env`.)*
5. **Start the Existing Network Sensor**:
   - Open `http://127.0.0.1:5173` in your browser.
   - Go to **Real-Time Sensor**, select the **Wi-Fi** interface matching your hotspot `IPv4 Address`, and click **Start Sensor Capture**.
   - *(Requires **Npcap** installed on Windows or launching FastAPI as Administrator.)*

### DEVICE 2 (Android Mobile with Termux)

1. **Install Termux**:
   - Install **Termux** from **F-Droid** (`https://f-droid.org/packages/com.termux/`) or the official Termux GitHub releases (avoid the outdated Google Play Store build).
2. **Install Required Packages in Termux**:
   ```bash
   pkg update && pkg upgrade -y
   pkg install -y python curl
   ```
3. **Copy the Device 2 Script to Termux** (or create `device2_attacker/` in Termux home):
   Copy `CyberShield-AI/device2_attacker/scenarios.py`, `android_termux_test.py`, and `device2_app.py` into Termux (e.g., via `adb push`, shared storage `~/storage/downloads/`, or `scp`).
4. **Configure the Laptop's LAN IP & Test Connectivity**:
   Replace `<LAPTOP_IPV4>` with the actual IPv4 address from `ipconfig` on Device 1:
   ```bash
   curl http://<LAPTOP_IPV4>:8000/api/lab/info
   ```
   You should receive a JSON response listing the lab endpoints and your phone's hotspot IP.
5. **Run Controlled Demonstration Scenarios from Termux**:
   - **Option A — Interactive Termux Menu**:
     ```bash
     cd ~/device2_attacker
     python android_termux_test.py --target-ip <LAPTOP_IPV4>
     ```
     Use the menu (`1` Connectivity, `2` Normal, `3` Port Scan, `4` Brute Force, `5` SQL Injection, `6` DoS-Like Load).
   - **Option B — Mobile-Friendly Browser UI on Android**:
     ```bash
     cd ~/device2_attacker
     python device2_app.py --host 127.0.0.1 --port 8090
     ```
     Then open `http://127.0.0.1:8090` in Chrome on your Android phone, enter `<LAPTOP_IPV4>`, and tap the scenario buttons.

### Android Hotspot Troubleshooting

- **Connection timed out / refused from Termux**:
  - Verify `ipconfig` IPv4 matches the IP entered in Termux (hotspot IPs can change on reconnect).
  - Confirm Windows Firewall is not blocking port `8000` and the Wi-Fi network profile is set to **Private** (not Public).
  - Verify FastAPI is bound to `0.0.0.0:8000`, not `127.0.0.1:8000`.
- **Wi-Fi Client / AP Isolation**:
  - Most Android hotspots allow traffic between the phone (gateway) and connected clients, though some carrier-locked or VPN-active phones isolate hotspot traffic. Disable any active VPN on both the Android phone and Windows laptop during testing.
- **Sensor shows 0 packets or permission error**:
  - Ensure **Npcap** is installed (`https://npcap.com/`) or run the FastAPI terminal as **Administrator**.
  - Confirm you selected the **Wi-Fi** interface in **Real-Time Sensor** (not `Loopback` or a disconnected adapter).
- **Brute Force / SQLi vs. Packet Capture**:
  - Brute Force and SQL Injection alerts are confirmed via Device 1's application security logs (`APPLICATION_LOG`), while Port Scan and DoS bursts are observed via packet capture and flow aggregation (`PACKET_CAPTURE` / `FLOW_AGGREGATION`).

