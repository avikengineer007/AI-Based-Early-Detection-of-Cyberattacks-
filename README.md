# AI-Based Early Cyberattack Detection System

An early-stage cyberattack detection system that identifies **Reconnaissance**, **Initial Access**, **Lateral Movement**, and **Command & Control** before data theft or damage occurs.

## Architecture
1. **Collection:** Zeek network flows (`conn.log`), Suricata IDS alerts (`eve.json`), and host logs (auth failures, process executions), plus public dataset cleaners for **CIC-IDS2017** and **UNSW-NB15**.
2. **Features:** Per-host behavioral features over sliding time windows (`src/features/window_features.py`), including port/IP diversity, SYN-only ratio, inter-arrival time coefficient of variation (`iat_cv` for beaconing), and east-west internal traffic ratio.
3. **Detection:**
   - **Rules (`src/detection/rules.py`):** Deterministic thresholds for fast scans, brute-force, and Suricata signatures.
   - **Gradient Boosting (`src/detection/gbdt_model.py`):** LightGBM multi-class classifier for known attack patterns.
   - **Anomaly Detection (`src/detection/anomaly_model.py`):** IsolationForest trained strictly on benign traffic to catch novel/evasive behaviors (slow scans, low-rate beaconing).
4. **Early Warning (`src/detection/correlator.py`):** Correlates weak signals per host into MITRE ATT&CK stages with an explainable `0–100` risk score.
5. **SOC Dashboard (`src/dashboard/app.py`):** FastAPI + interactive web UI showing timeline, evidence, alert reasons, and analyst feedback.

## Safety & Operational Rules
- **Isolated Lab Only:** `docker-compose.yml` uses `internal: true` on the `isolated_lab` bridge network—no internet or host LAN routing.
- **Detection-Only by Default:** Blocking or quarantine actions require explicit analyst approval.

## Quickstart
```bash
pip install -r requirements.txt
pytest -v
python demo.py
uvicorn src.dashboard.app:app --host 127.0.0.1 --port 8000
```

### Docker Lab
```bash
docker compose up --build
```

## Limitations
- **Simulated Lab Telemetry:** The included `demo.py` uses synthetic Zeek/Suricata/host telemetry for reproducible offline testing; real-world deployment requires live Zeek/Suricata sensors.
- **Public Dataset Caveats:** CIC-IDS2017 contains known flow-termination quirks, `Infinity`/`NaN` values, and duplicate rows (handled in `src/collectors/public_datasets.py`), and its synthetic background traffic may not match every enterprise network.
- **Encrypted Payloads:** Without TLS inspection or JA3/JA4 enrichment, C2 detection relies on flow timing (`iat_cv`) and byte-ratio metadata rather than payload inspection.
