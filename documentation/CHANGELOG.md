# Changelog

## [Phase B] - 2026-11-30 — Linux Port
### Added
- Split dependencies into `requirements/base.txt`, `requirements/linux.txt` (`pyudev`), `requirements/windows.txt` (`pywin32; sys_platform == "win32"`), `requirements/ml.txt`, `requirements/hpc.txt`, and `requirements/dev.txt`.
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

## [Phase A] - 2026-11-30 — Stabilize Stage 1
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
- `collectors/usb_collector.py`: refactored `_store_event()` to use `ingest_event()` (Windows `OpenEventLog` channel issue remains UNVERIFIED until Phase B Linux/Windows rewrite).
- `forensics_core/settings.py`, `api_app/views.py`, `main.py`: enforced `DJANGO_DEBUG`, `DJANGO_ALLOWED_HOSTS`, `PROJECT_TIMEZONE`, non-debug `DJANGO_SECRET_KEY` check, token auth (`Bearer` / `X-API-Token`), `FORENSICS_IMPORT_DIR` path restriction, `dashboard` in `INSTALLED_APPS`, and `127.0.0.1` default bind.
- `requirements.txt`: made `pywin32` conditional on `sys_platform == "win32"` and removed unused `scapy`.
- Converted repository text files to LF line endings and removed hardcoded user paths from `.env.example` and `scripts/verify_environment.ps1`.

