# Changelog

## [] - 2026-12-01 — Documentation & Truthfulness Pass
### Added
- `documentation/linux_setup.md`, `documentation/hpc_param_rudra.md`, `documentation/forensics_methodology.md`, and `documentation/ml_evaluation.md`.

### Changed
- `README.md`: replaced over-claimed "100%/Compliant" badges and outdated module-1-only text with an explicit `Implemented / Verified-by-test / Verified-on-hardware` matrix mapped to tests and real Python version (`3.14.2` tested locally; `3.12`/`3.13` in CI).

## [] - 2026-12-01 — Integration, Mobile API & Client, Demo Hygiene, E2E
### Added
- `api_app/views.py` & `api_app/urls.py`: added authenticated `/api/alerts/`, `/api/alerts/<alert_id>/review/`, `/api/risks/`, and `/api/cases/` endpoints with `AuditLog` tracking.
- `documentation/api.md`: JSON API reference.
- `database_app/management/commands/seed_demo.py` & `reset_demo.py`: explicit `[DEMO]` / `is_demo=True` seeding and cleanup commands.
- `tests/test_phase_g_e2e.py`: end-to-end traceability test and demo/mobile API tests.

### Changed
- `dashboard/views.py`: added `device` and `severity` query filters to `/timeline/`.

## [] - 2026-12-01 — DoS/DDoS Detection & Lab Defense
### Added
- `database_app/models.py` (migration `0006`): added `TrafficWindow`, `MitigationAction`, and `AuditLog`.
- `config/defense_thresholds.yaml`, `defense/monitor.py`, and `defense/detector.py`: Nginx access log & `ss` parsers, local loopback/private probe, baseline calibration (`calibrate_baseline()`), `POSSIBLE_DDOS` alerting, and detection-rate/FAR evaluation.
- `defense/mitigate.py`, `scripts/nft_mitigate_helper.sh`, and `deploy/sudoers.d/forensics-nft`: allowlist-protected temporary `nftables` block & Nginx `limit_req`/`limit_conn` generator, dry-run default, manual approval, max concurrent blocks cap, auto-expiry, and `AuditLog` persistence.
- `lab/load_generator.py` & `documentation/defense_lab_setup.md`: bounded benign HTTP load generator restricted to `127.0.0.1`/private lab addresses.
- Dashboard `/ddos/` and `/protection/` pages with approve/revoke controls.
- `tests/test_phase_f_defense.py`.

### Added
- Dashboard `/performance/` view with Chart.js throughput and speedup plots.
- `tests/test_phase_e_hpc.py`.

## [] - 2026-12-01 — Data Pipeline + AI
### Added
- `database_app/models.py` (migration `0004`): added `ModelVersion`, `AIPrediction`, `RiskAssessment`, and `SecurityAlert`.
- `ml/data/schema.py`, `ml/data/loader.py`, `ml/data/splits.py`, and `ml/FEATURES.md`: versioned 12-feature schema (`1.0.0`), chunked CIC-IDS2017 CSV loader (strips spaces, cleans Inf/NaN, drops exact duplicates with row traceability), `NetworkFlow` converter, and leakage-resistant day/time-ordered splits + expanding-window time-aware CV.
- `ml/models/`: `IsolationForestDetector` (trained on `BENIGN` only, validation-tuned threshold, per-feature deviation explanations), `RandomForestDetector` (`class_weight='balanced'`, feature-importance/SHAP explanations), and `SequenceDetector` (PyTorch GRU over time-ordered per-source windows, CPU/GPU, with pure-Python fallbacks when ML packages are absent).
- `ml/eval.py` & `ml/train.py`: precision/recall/F1 (macro & per-class)/FPR/confusion matrix/PR curve/inference latency saved as JSON + PNG under `ml/reports/<run_id>/`, local MLflow tracking (`mlruns/`), and `make train-if` / `make train-rf` / `make train-seq`.
- `scripts/download_datasets.md`: manual CIC-IDS2017 / CIC-DDoS2019 download instructions (`data/` gitignored).
- Dashboard `/ai/` view and review endpoints (`/ai/alerts/<id>/review/`, `/ai/predictions/<id>/review/`).
- `tests/test_stage3_ai.py`.

## [] - 2026-12-01 — Digital Forensics
### Added
- `forensics/extractors.py`: static PDF metadata/tag extractor (`pypdf`/`exiftool`/pure-Python fallback) and static APK extractor (`zipfile` + binary AXML `RES_XML_TYPE` parser, `.dex` Shannon entropy, native `.so` list, signing cert hashes), logging `CustodyEntry(action='accessed')` via `evidence.vault.log_access()`.
- `rules/forensic_indicators.yar` and `forensics/yara_scanner.py`: indicator-only YARA rules (`yara-python` + pure-Python fallback).
- `forensics/correlate.py`: temporal/attribute correlation engine (`apk_file_install_network_sequence`, `usb_connect_to_file_activity`, `pdf_download_to_network_activity`) using non-verdict indicator language.
- `forensics/timeline.py`: `build_incident_timeline(case)` merging events, artifacts, correlations, and findings chronologically.
- `forensics/reports.py`: HTML + PDF case report generator (`reportlab`/pure-Python PDF 1.4 fallback) with evidence IDs, hashes, custody log, artifacts, correlations, findings, limitations, human-review sign-off, and `CustodyEntry(action='exported')` logging.
- Dashboard views & templates: `/cases/`, `/cases/<case_id>/`, `/cases/<case_id>/report/{html,pdf}/`, `/evidence/<evidence_id>/`, `/findings/<finding_id>/review/`.
- Fixtures `test_data/android_samples/sample_binary_manifest.apk` and `test_data/pdf_samples/sample_harmless.pdf` documented in `test_data/README.md`.
- `tests/test_stage2_forensics.py` covering static extractors, YARA indicators, full scenario correlation, HTML/PDF report traceability, and dashboard review workflow.

## [] - 2026-11-30 — Linux Port
### Added
- `collectors/usb_collector_linux.py`: `LinuxUSBCollector` using `pyudev.Monitor` (`subsystem='usb'`, `device_type='usb_device'`, `add`/`remove`), `USBEventSource` abstraction for unit testing, `add`/`remove` pairing for `connection_duration_seconds`, and read-only `journalctl -k`/`dmesg` backfill.
- `collectors/usb_collector_factory.py`: platform-aware `create_usb_collector(config)` factory (`sys.platform`).
- POSIX shell scripts replacing `.ps1` scripts: `scripts/install_requirements.sh`, `scripts/verify_environment.sh`, `scripts/run_project.sh`.
- `deploy/systemd/forensics-web.service` and `deploy/systemd/forensics-collectors.service` (unprivileged `forensics` user, `wireshark`/`plugdev` supplementary groups, `gunicorn` + `whitenoise`).
- `Makefile` (`install`, `test`, `lint`, `run`, `run-prod`, `migrate`, `collectstatic`) and `.github/workflows/ci.yml` (Ubuntu 24.04, Python 3.12 & 3.13 matrix).
- `tests/test_usb_linux_collector.py` and `EvtRender` XML parsing test in `tests/test_usb_collector.py`.

### Changed
- `collectors/usb_collector.py`: rewritten to use `win32evtlog.EvtSubscribe` + `EvtRender` XML parsing (marked UNVERIFIED on real hardware).
- `collectors/android_collector.py` and `collectors/network_collector.py`: updated tool discovery (`adb`, `tshark`, `dumpcap`) using `pathlib.Path` and Linux standard paths.
- `forensics_core/settings.py`: enabled `WhiteNoiseMiddleware` and `CompressedManifestStaticFilesStorage` when `whitenoise` is installed.
- `documentation/usb_testing_guide.md`: updated for Linux `pyudev` + `plugdev` manual stick testing.
- Removed `scripts/install_requirements.ps1`, `scripts/verify_environment.ps1`, and `scripts/run_project.ps1`.

## [] - 2026-11-30 — Stabilize 
### Added
- `forensics_core/ingest.py`: centralized `ingest_event()` pipeline (`parse -> normalize -> validate -> burst dedup -> save`).
- `evidence/vault.py`: immutable evidence vault (`acquire()`, `verify()`, `log_access()`) with read-only copies under `evidence/original_logs/`, working copies under `evidence/processed/`, and JSON manifests under `evidence/manifests/`.
- `database_app/models.py`: added `CustodyEntry`, `HashRecord`, `NetworkFlow`, `EvidenceFile.vault_path`, `EvidenceFile.working_path`, `Event.is_demo`, and new event types (`apk_uninstalled`, `app_updated`, `network_flow`) via migration `0002`.
- `collectors/collector_manager.py`: shared lazy-singleton collector registry working under both `main.py` and `manage.py runserver`.
- Vendored Bootstrap 5.3.2, Bootstrap Icons 1.11.1, and Chart.js 4.4.0 into `dashboard/static/vendor/` for offline/isolated lab operation.
- Real 24-hour hourly event chart on the Overview dashboard using portable `TruncHour` aggregation.
- `tests/test_vault_and_api.py` and expanded tests for magic bytes, watchdog end-to-end, Android install/uninstall/reinstall/persistence, USB mocked event reading, flow aggregation, PSH/URG flags, API auth, and path restriction.

### Changed
- `processing/deduplicator.py`: implemented 5-second burst-duplicate window by `source_record_id`; hash deduplication now reuses `EvidenceFile` without dropping `Event` rows.
- `processing/normalizer.py`: removed dead `strptime` branch; naive datetimes now default to `PROJECT_TIMEZONE` (`Asia/Kolkata`).
- `collectors/file_collector.py`: added magic-byte detection (`PDF`, `APK`, `ZIP`, `ELF`, `PE`), extension/signature mismatch warnings, xattr/`Zone.Identifier` origin metadata, vault acquisition, and `Device` linkage.
- `collectors/android_collector.py`: added uninstall detection, install-time timestamps and dedup keys (recording reinstalls), extended `dumpsys` metadata (`installerPackageName`, permissions, signing cert), and DB-persisted snapshot baselines.
- `collectors/network_collector.py`: added 5-tuple `NetworkFlow` aggregation, `PSH`/`URG` TCP flags, file-hash-prefixed `source_record_id`, loopback/lab-guarded `tshark` live capture, and `Device` linkage.
- `collectors/usb_collector.py`: refactored `_store_event()` to use `ingest_event()` (Windows `OpenEventLog` channel issue remains UNVERIFIED until Linux/Windows rewrite).
- `forensics_core/settings.py`, `api_app/views.py`, `main.py`: enforced `DJANGO_DEBUG`, `DJANGO_ALLOWED_HOSTS`, `PROJECT_TIMEZONE`, non-debug `DJANGO_SECRET_KEY` check, token auth (`Bearer` / `X-API-Token`), `FORENSICS_IMPORT_DIR` path restriction, `dashboard` in `INSTALLED_APPS`, and `127.0.0.1` default bind.
- `requirements.txt`: made `pywin32` conditional on `sys_platform == "win32"` and removed unused `scapy`.
- Converted repository text files to LF line endings and removed hardcoded user paths from `.env.example` and `scripts/verify_environment.ps1`.

