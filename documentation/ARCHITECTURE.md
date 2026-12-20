# CyberShield AI — Architecture & Design Documentation

## 1. End-to-End Data Flow

```
Network Traffic Simulator (Python)
        │  Synthetic CICIDS2017-aligned flow records (2-5s interval)
        ▼
FastAPI Pipeline Service
        │
        ├──► Feature Extraction (18 CICIDS2017 flow features)
        ├──► ML Intrusion Detection (Random Forest primary, XGBoost comparison)
        ├──► SHAP TreeExplainer (Real feature attributions)
        ├──► Threat Correlation & Risk Scoring (separate from ML confidence)
        │
        ├──► PostgreSQL 18 (6 normalized tables)
        │       ├─ network_traffic_records
        │       ├─ security_alerts
        │       ├─ alert_explanations
        │       ├─ threat_correlations
        │       ├─ analyst_investigations
        │       └─ blockchain_transactions
        │
        ├──► Canonical JSON + SHA-256 Hashing
        │       └─ Excludes mutable status/tx metadata
        │
        ├──► Private Ethereum Ledger (Hardhat + CyberShieldAudit.sol)
        │       └─ Immutable alert_id -> bytes32 SHA-256 mapping + events
        │
        └──► WebSocket (/ws/live) ──► React + Vite + Tailwind + Recharts SOC UI
```

## 2. ML Training & Evaluation (CICIDS2017)

- **Dataset**: 26,018 cleaned real flow records streamed from `c01dsnap/CIC-IDS2017` across `BENIGN` (8,000), `DOS` (6,000), `BRUTE FORCE` (6,000), `PORT SCAN` (5,997), and `SQL INJECTION` (21).
- **Train/Test Separation**: Stratified 80/20 split (`20,814` train / `5,204` held-out test). Rare class oversampling (`SQL INJECTION` 17 training samples) is applied strictly on `X_train` to prevent test leakage.
- **Evaluated Metrics on Held-Out Test Set (`trained_models/model_metadata.json`)**:
  - **Random Forest (Primary)**: Accuracy `99.56%`, Weighted F1 `99.55%`, Benign False-Positive Rate `0.4375%`.
  - **XGBoost (Comparison)**: Accuracy `99.63%`, Weighted F1 `99.64%`, Benign False-Positive Rate `0.5000%`.

## 3. Cryptographic Integrity & Tamper Detection

- `CyberShieldAudit.sol` enforces write-once immutability per `alertId` (`require(!alertRecords[alertId].exists, "Alert hash already recorded")`).
- Canonical alert payload includes immutable detection attributes (`alert_id`, `timestamp`, `attack_category`, `src_ip`, `src_port`, `dst_ip`, `dst_port`, `protocol`, `confidence_score`, `risk_score`, `risk_level`, `severity`, `description`) and excludes mutable investigation or verification metadata.
- **Verify Integrity** recomputes the SHA-256 digest from the current PostgreSQL row and queries `CyberShieldAudit.verifyIntegrity(alertId, currentHash)` on-chain, returning `VERIFIED`, `TAMPERED`, `PENDING`, or `ERROR`.
- **Controlled Tamper Test** mutates the PostgreSQL row without modifying the Ethereum smart contract so analysts can verify tamper detection end-to-end.
