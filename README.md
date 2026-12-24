# ForensicsOS — Live Network & File Monitoring Platform

A Django 6 / SQLite live network and file monitoring platform with an immutable evidence vault, unsupervised AI anomaly detection, and a web dashboard.

## Components

- **Collectors (`collectors/`)**:
  - **Network Collector** (`collectors/network_collector.py`): Offline PCAP/PCAPNG import and live rolling `tshark` capture on allow-listed interfaces (loopback or lab hotspot), bidirectional 5-tuple flow aggregation, DNS query / TLS SNI / plaintext HTTP metadata extraction, and ring-buffer PCAP preservation into the evidence vault on alert.
  - **File Collector** (`collectors/file_collector.py`): Watches `test_data/watched_downloads/` with `watchdog` for recent downloads/creations and deletions, magic-byte file type detection, SHA-256 verification, and vault acquisition.
  - **USB Collector** (`collectors/usb_collector.py`): Windows CIM/WMI + Event Log monitoring with policy-based classification (`Known Device`, `Unknown Device`, `Unauthorized Device`, `Suspicious Activity`).
- **Evidence Vault (`evidence/vault.py`)**: Read-only acquisition copies under `evidence/original_logs/`, working copies under `evidence/processed/`, JSON manifests, SHA-256 verification, `CustodyEntry`, and `HashRecord` history.
- **Ingest Pipeline (`forensics_core/ingest.py`)**: Centralized `ingest_event()` performing parse, normalize, validate, burst deduplication, and database storage.
- **Device Identity Resolver (`devices/resolver.py`)**: Resolves network hosts by MAC first with a configurable IP fallback window and reassignment guard, supporting cross-identifier search via `flows_for()`.
- **AI Anomaly Scoring (`ml/`, `database_app/management/commands/score_live.py`)**:
  - 10-second per-device `DeviceWindow` features (`ml/FEATURES.md`), train-only `FlowPreprocessor` (`log1p` + `StandardScaler`), and five unsupervised detectors (Isolation Forest, Autoencoder, LOF, One-Class SVM, Statistical Baseline) combined via `AnomalyEnsemble`.
  - Live scoring worker (`python manage.py score_live`) producing `AIPrediction`, `RiskAssessment`, and `SecurityAlert` records for human review.
  - Labeled lab evaluation (`lab/mark_attack.py`, `python -m ml.evaluate_live --device all`) with validation-only threshold selection and F1-weighted model selection.
- **Dashboard & API (`dashboard/`, `api_app/`)**:
  - Authenticated Django web dashboard (vendored Bootstrap & Chart.js) including Overview, Live Threat HUD, Network Activity, File Activity, USB Forensics, Timeline, Evidence Vault, AI Analysis, Collectors, and Reports.
  - Token- and session-authenticated JSON API under `/api/`.

## Quick Start

### Windows (PowerShell)
```powershell
.\.venv\Scripts\python.exe manage.py migrate --noinput
.\.venv\Scripts\python.exe manage.py create_initial_admin
.\.venv\Scripts\python.exe manage.py runserver 127.0.0.1:8000
```
In separate terminals (use an Administrator PowerShell for live `tshark` capture):
```powershell
.\.venv\Scripts\python.exe main.py --collectors network,file,usb --no-server
.\.venv\Scripts\python.exe -m ml.train_live --device all
.\.venv\Scripts\python.exe manage.py score_live --interval 5
```

## Security & Privacy Boundaries
- Authorized loopback and isolated lab networks only.
- HTTPS payloads are never decrypted; only domain names (DNS queries and TLS SNI) are extracted for encrypted traffic.
- Plaintext HTTP body capture is disabled by default (`network_monitoring.capture_http_bodies: false`).
- AI outputs are indicators for human review, not automated verdicts.
- All dashboard pages and Django admin require login.

## Documentation
- [documentation/network_capture_guide.md](documentation/network_capture_guide.md)
- [documentation/ml_evaluation.md](documentation/ml_evaluation.md)
- [documentation/api.md](documentation/api.md)
- [documentation/limitations.md](documentation/limitations.md)
