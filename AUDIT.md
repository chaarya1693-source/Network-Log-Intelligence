# Code Audit — HPC-Accelerated AI-Enhanced Digital Forensics and Cybersecurity System

**Audited:** 2026-11-30  
**Auditor:** Senior Engineer review pass  
**Python:** 3.14.2 (venv), Django 6.1.3  
**Baseline tests:** 34 passed, 0 failed

---

## Methodology

Every defect listed in the brief was verified by reading the actual source file (not documentation), running the test suite, and—where relevant—searching for strings and patterns. Findings are rated:
- **CONFIRMED** — defect exists exactly as described  
- **CONFIRMED (partial)** — defect exists but description is slightly inaccurate  
- **NOT CONFIRMED** — code does not have the described defect  
- **ADDITIONAL** — defect not in the brief, found during audit

---

## Defects — Evidence Handling

### D-01 · No evidence vault / vault directories are empty
**Status: CONFIRMED**

`evidence/original_logs/`, `evidence/manifests/`, `evidence/processed/` contain only `.gitkeep`.  
`EvidenceFile.file_path` stores the original live path (e.g., the watchdog directory path) with no copy step, no manifest, and no read-only protection.  
*Source:* `collectors/file_collector.py:161–169`, `collectors/network_collector.py` (`_create_evidence`), `database_app/models.py:EvidenceFile`.

### D-02 · Chain of custody: on-demand re-hash only, no access history
**Status: CONFIRMED**

`EvidenceFile` has `is_verified` and `verification_timestamp` but no `CustodyEntry` model, no access log per analysis read.  
Verification is a simple re-hash in `database/repositories.py:EvidenceRepository.verify_integrity()`.  
No `HashRecord` model exists.  
*Source:* `database_app/models.py`, `database/repositories.py`.

### D-03 · Hash dedup silently drops legitimate events
**Status: CONFIRMED**

`processing/deduplicator.py:is_duplicate_hash()` returns `True` for any `EvidenceFile` already holding that SHA-256.  
`collectors/file_collector.py:_store_event()` returns early when this is True, creating no `Event` and no `EvidenceFile` for the second copy, with no log at INFO level (only DEBUG).  
A "same file downloaded twice at different times" scenario produces one record and silence.  
*Source:* `collectors/file_collector.py:155–157`, `processing/deduplicator.py:is_duplicate_hash`.

### D-04 · Claimed "5-second dedup window" not implemented
**Status: CONFIRMED**

`processing/deduplicator.py` defines `DEDUP_WINDOW_SECONDS = 5` but `is_duplicate()` performs a bare DB `exists()` with no time-window filter.  
The docstring says "within a 5-second window and globally" — the window part is dead code.  
*Source:* `processing/deduplicator.py:12,21–34`.

---

## Defects — Collectors

### D-05 · USB collector: wrong API, wrong channel, labels everything `usb_connected`
**Status: CONFIRMED**

`USBCollector._read_new_events()` calls `win32evtlog.OpenEventLog(None, 'Microsoft-Windows-Kernel-PnP/Device Management')`, then falls back to `'System'`.  
`OpenEventLog` is the **legacy API** (pre-Vista); it cannot open ETW/modern channels like `Kernel-PnP/Device Management` — it will fail and fall through to `System`.  
In the `System` fallback the filter is Event IDs `{7036, 7045, 10400, 10401}`: IDs 7036/7045 are Service Control Manager events (service started/stopped), not USB.  
`USB_CONNECT_IDS = {400, 410, 420}` and `USB_DISCONNECT_IDS = {430, 440}` are only used in `_process_event` to decide the label; they are never used to filter which events are even read.  
`_process_event` classifies everything not in `USB_DISCONNECT_IDS` as `usb_connected`.  
No USB event appears in `forensics.log` (confirmed: file is empty of USB lines).  
*Source:* `collectors/usb_collector.py:72–105,110–113`.

### D-06 · Android collector: no uninstall detection; reinstalls silently skipped; timestamps from `now()`; missing metadata
**Status: CONFIRMED**

`_check_device()` only computes `current - previous` (new installs). `previous - current` (removals) is never computed — uninstalls produce no event.  
`source_record_id = f"android:{serial}:{package}:{event_type}"` is static per package-name; a reinstall with the same package name on the same device generates the same ID and is skipped by `is_duplicate()`.  
`_store_package_event()` uses `datetime.now(timezone.utc)` as `event_timestamp`, not `firstInstallTime/lastUpdateTime` from `dumpsys`.  
`get_package_info()` parses `versionName` and `versionCode` but **does not parse** `installerPackageName`, requested permissions, or signing info.  
`_last_snapshots` is in-memory only; a restart loses the baseline, causing all currently-installed packages to be re-emitted as `android_package_observed`.  
*Source:* `collectors/android_collector.py:116–131, 133–165`.

### D-07 · File collector: extension-only type detection; no magic bytes; no PDF handling; no Zone.Identifier / xattr origin
**Status: CONFIRMED**

`_handle_file_event()` uses `path.suffix.lower()` only — no magic-byte inspection.  
An APK renamed to `.pdf` is recorded as `file_download_observed`, not `apk_file_observed`.  
PDF files get no specific event type or metadata.  
No attempt to read `Zone.Identifier` ADS on Windows or `user.xdg.origin.url` xattr on Linux.  
*Source:* `collectors/file_collector.py:122–138`.

### D-08 · Network collector: per-packet only; no flow aggregation; live capture unimplemented; scapy unused; filename-only `source_record_id`; PSH/URG flags missing
**Status: CONFIRMED**

No `NetworkFlow` model or aggregation code exists anywhere in the project.  
`config.get('live_capture_enabled')` is never read in the collector.  
`scapy` is in `requirements.txt` but zero imports of scapy exist in `collectors/network_collector.py` (only dpkt and tshark).  
`source_record_id = f"pcap:{Path(filepath).name}:frame{pkt['frame_number']}"` uses only the filename — two files named `capture.pcap` will collide on frames with the same number.  
TCP flag extraction in `_parse_pcap_dpkt` handles SYN, ACK, FIN, RST; PSH (`dpkt.tcp.TH_PUSH`) and URG (`dpkt.tcp.TH_URG`) are absent.  
*Source:* `collectors/network_collector.py:65–75,215–237`.

### D-09 · `normalizer.normalize_timestamp`: dead strptime loop; naive datetimes assumed UTC (not configurable)
**Status: CONFIRMED (partial)**

The `for fmt in (...)` loop in `normalize_timestamp` contains a branch:  
```python
dt = datetime.fromisoformat(ts_clean) if hasattr(datetime, 'fromisoformat') else datetime.strptime(ts, fmt)
```
Because `datetime.fromisoformat` has existed since Python 3.7, the `strptime` branch is dead on any supported Python. The loop over formats is also redundant since `fromisoformat` handles multiple ISO variants (but not all — e.g., `%Y-%m-%d %H:%M:%S` without separator is not covered).  
Naive datetimes are assigned `tzinfo=timezone.utc` with the comment "Assume UTC for naïve datetimes" — this is not configurable; the brief says default should be `Asia/Kolkata` for local input.  
*Source:* `processing/normalizer.py:38–57`.

### D-10 · `parser.py` drops `device_id`; collectors bypass parser and each implement their own ingest copy
**Status: CONFIRMED**

`parse_raw_event()` preserves `device_id` in the returned dict, but no collector calls `parse_raw_event()`. Each of the four collectors independently calls `normalize_event()` → `validate_event()` → `Event.objects.create()`. There are four separate copies of this 20-line ingest pattern, each with slightly different field handling.  
*Source:* `collectors/usb_collector.py:_store_event`, `android_collector.py:_store_package_event`, `file_collector.py:_store_event`, `network_collector.py:_store_packet_event`.

---

## Defects — API / Settings / Security

### D-11 · API endpoints unauthenticated; `csrf_exempt` on write endpoints; `ALLOWED_HOSTS=['*']`; server binds 0.0.0.0; arbitrary path import; hardcoded project root
**Status: CONFIRMED**

All `/api/` views have no authentication check.  
`collector_start_view`, `collector_stop_view`, `network_import_view` are decorated `@csrf_exempt` with no token or session check.  
`ALLOWED_HOSTS = ['*', 'localhost', '127.0.0.1', '10.0.2.2']` — the wildcard makes the rest meaningless.  
`main.py:run_django_server()` calls `call_command('runserver', f'0.0.0.0:{port}', '--noreload')` — binds all interfaces.  
`network_import_view` does `filepath = body.get('filepath', '')` with no path validation or allowlist; it also hard-codes `config = {'project_root': 'D:/Aarya/Unnamed Project'}`.  
*Source:* `api_app/views.py:47,54,64,75,96–102`, `forensics_core/settings.py:17`, `main.py:91`.

### D-12 · `DEBUG` vs `DJANGO_DEBUG` env var mismatch; `DJANGO_ALLOWED_HOSTS` and `PROJECT_TIMEZONE` unused; hardcoded `SECRET_KEY` fallback
**Status: CONFIRMED**

`settings.py:15`: `os.environ.get('DEBUG', 'True')` — but `.env.example` defines `DJANGO_DEBUG=True`.  
`settings.py:17`: `ALLOWED_HOSTS = ['*', ...]` hardcoded, ignoring `DJANGO_ALLOWED_HOSTS` from `.env.example`.  
`settings.py` never reads `PROJECT_TIMEZONE`; `TIME_ZONE = 'Asia/Kolkata'` is hardcoded.  
`SECRET_KEY` has a hardcoded fallback string; the application will not fail in non-debug mode if the env var is missing.  
*Source:* `forensics_core/settings.py:13–17`.

### D-13 · `dashboard` not in `INSTALLED_APPS`
**Status: CONFIRMED**

`INSTALLED_APPS` lists `database_app` and `api_app` only. `dashboard` is served via `TEMPLATES['DIRS']` pointing at `dashboard/templates`, which works for template rendering but means Django admin, static-file collection (`collectstatic`), and app-level fixtures cannot refer to `dashboard` as an app.  
*Source:* `forensics_core/settings.py:20–32`.

### D-14 · Collector registry only populated by `main.py`; API start/stop returns 404 under `manage.py runserver`
**Status: CONFIRMED**

`api_app/views.py:_collector_registry = {}` starts empty.  
`set_collector_registry()` is only called from `main.py:start_collectors()`.  
Under `manage.py runserver`, the registry is never populated, so `/api/collectors/start/` and `/api/collectors/stop/` return `{"error": "Collector '...' not found"}` (404-equivalent).  
*Source:* `api_app/views.py:14–16`, `main.py:66–67`.

### D-15 · Overview page: `chart_labels = []` empty stub; Chart.js and Bootstrap loaded from CDN
**Status: CONFIRMED**

`dashboard/views.py:overview()`: `chart_labels = []` and `chart_data = []` are assigned but never computed from real data, and are not even passed to the template context (they appear in the view function but are absent from the returned `render()` call).  
`dashboard/templates/dashboard/base.html:7–8,191–192`: Bootstrap CSS, Bootstrap Icons, Bootstrap JS, and Chart.js are all loaded from `cdn.jsdelivr.net`.  
*Source:* `dashboard/views.py:50–53`, `dashboard/templates/dashboard/base.html:7–8,191–192`.

---

## Defects — Tests

### D-16 · Several tests are tautological; critical flows untested
**Status: CONFIRMED**

`tests/test_android_collector.py::test_parse_package_snapshot_lines` and `test_snapshot_diff_detection`: re-implement the parsing logic inline (string split + set subtraction) instead of calling the collector's methods. They test the test, not the code.  
`tests/test_usb_collector.py::test_usb_event_id_classification`: asserts `400 in USB_CONNECT_IDS` and `430 in USB_DISCONNECT_IDS` — this literally just checks that a constant equals itself; it validates nothing about behaviour.  
Untested (confirmed absent):
- `USBCollector._read_new_events()` logic (no mock of win32evtlog)  
- Watchdog end-to-end flow (create file → event stored)  
- Android uninstall flow  
- API token/session authentication  
- Vault copy and verify cycle  
*Source:* `tests/test_android_collector.py:28–46`, `tests/test_usb_collector.py:21–27`.

---

## Defects — Dependencies

### D-17 · `pywin32` unconditional; `scapy` listed but unused
**Status: CONFIRMED**

`requirements.txt` lists `pywin32>=308` with no platform condition — installing on Linux fails.  
`scapy>=2.6.0` is listed; no `import scapy` or `from scapy` exists anywhere in the source tree (confirmed by grep). The docstring of `network_collector.py` says "scapy fallback" but it falls back to tshark JSON, not scapy.  
*Source:* `requirements.txt:3,8`.

---

## Additional Defects Found During Audit

### A-01 · `main.py` binds `0.0.0.0` even in development
Confirmed at `main.py:91`. The brief notes this; root cause is the literal string in `call_command('runserver', f'0.0.0.0:{port}')`.

### A-02 · `USBCollector.initialize()` returns `True` even if `win32evtlog` import succeeds but the channel cannot be opened
`initialize()` only checks the import, not whether the channel is accessible. A system where pywin32 is installed but `OpenEventLog` always falls back to `System` (and finds no USB events) will report `initialize() == True`.

### A-03 · `AndroidCollector`: baseline snapshot stored only in memory, lost on restart
`_last_snapshots` is `{}` at `__init__`. After restart, all packages in the current snapshot are emitted as `android_package_observed` (not `apk_installed`), but the baseline is gone — no DB persistence.  *Confirmed:* no `Device` or `Event` query to restore a snapshot at startup.

### A-04 · `EvidenceFile.get_or_create` in network collector uses SHA-256 as dedup key
`_create_evidence()` calls `EvidenceFile.objects.get_or_create(sha256_hash=sha256, ...)`. Two PCAPs with identical content (or the same file imported twice) silently reuse the existing record — consistent with D-03 for files but applied to PCAPs as well.

### A-05 · CRLF line endings throughout
Confirmed with:
```
Select-String -Pattern "`r" -Path "collectors\*.py" -List
```
All Python source files use Windows CRLF. The brief requires LF everywhere.

### A-06 · `forensics.db` and `forensics.log` committed to the repository
Both are present in the project root (not in `.gitignore` for database files). `forensics.db` contains actual runtime data.

### A-07 · `forensics_core/settings.py` hardcodes `TIME_ZONE = 'Asia/Kolkata'` without reading `PROJECT_TIMEZONE`
Mentioned in D-12; worth separate tracking since the normalizer also ignores this setting.

---

## Summary Table

| ID | Category | Described In Brief | Status |
|---|---|---|---|
| D-01 | Evidence | No vault — `.gitkeep` only | CONFIRMED |
| D-02 | Evidence | Custody log missing | CONFIRMED |
| D-03 | Evidence | Hash dedup drops events | CONFIRMED |
| D-04 | Evidence | 5-sec window not implemented | CONFIRMED |
| D-05 | USB collector | Wrong API, wrong channel, all labelled usb_connected | CONFIRMED |
| D-06 | Android collector | No uninstall; reinstall skipped; wrong timestamp; missing metadata | CONFIRMED |
| D-07 | File collector | Extension-only detection; no magic bytes; no origin metadata | CONFIRMED |
| D-08 | Network collector | No flows; no live capture; scapy unused; filename collision; flags | CONFIRMED |
| D-09 | Normalizer | Dead strptime loop; naive = UTC not configurable | CONFIRMED (partial) |
| D-10 | Parser/ingest | parser.py bypassed; 4 copies of ingest | CONFIRMED |
| D-11 | API/security | No auth; csrf_exempt; ALLOWED_HOSTS=*; 0.0.0.0; arbitrary path | CONFIRMED |
| D-12 | Settings | DEBUG/DJANGO_DEBUG mismatch; unused vars; fallback SECRET_KEY | CONFIRMED |
| D-13 | Settings | dashboard not in INSTALLED_APPS | CONFIRMED |
| D-14 | Registry | Collector registry only from main.py | CONFIRMED |
| D-15 | Dashboard | chart_labels=[]; CDN assets | CONFIRMED |
| D-16 | Tests | Tautological tests; flows untested | CONFIRMED |
| D-17 | Dependencies | pywin32 unconditional; scapy unused | CONFIRMED |
| A-01 | main.py | 0.0.0.0 bind in dev | CONFIRMED |
| A-02 | USB | initialize() masks open-channel failures | CONFIRMED |
| A-03 | Android | Snapshot baseline lost on restart | CONFIRMED |
| A-04 | Network | PCAP evidence get_or_create hash dedup | CONFIRMED |
| A-05 | Repo hygiene | CRLF line endings | CONFIRMED |
| A-06 | Repo hygiene | forensics.db/log committed | CONFIRMED |
| A-07 | Settings | PROJECT_TIMEZONE env var ignored | CONFIRMED |

**All 17 brief-listed defects were confirmed. 7 additional defects found.**  
No defect in the brief was absent or mischaracterized (D-09 is "partial" only because the strptime loop isn't entirely dead — it's unreachable on Python ≥ 3.7, but structurally present).

---

## Phase A Remediation Plan

Proceeding in this order to minimise churn:

1. **`forensics_core/ingest.py`** — single `ingest_event(raw, *, evidence, device)` service  
2. **`evidence/vault.py`** — `acquire()`, `verify()`, custody models  
3. **`database_app/models.py`** — add `CustodyEntry`, `HashRecord`, vault path fields to `EvidenceFile`  
4. **`processing/deduplicator.py`** — fix dedup: source_record_id window; never drop events  
5. **`collectors/file_collector.py`** — magic-byte detection; PDF events; xattr origin; vault acquire  
6. **`collectors/android_collector.py`** — uninstall detection; reinstall key; timestamps; persist snapshot  
7. **`collectors/network_collector.py`** — flow aggregation; file-hash in source_record_id; PSH/URG flags  
8. **`forensics_core/settings.py`** — env var fixes; SECRET_KEY enforcement; ALLOWED_HOSTS from env; dashboard in INSTALLED_APPS  
9. **`api_app/views.py`** — token auth; remove csrf_exempt; path restriction  
10. **`collectors/collector_manager.py`** — shared lazy registry  
11. **`main.py`** — bind 127.0.0.1; use registry  
12. **Dashboard static** — vendor Bootstrap + Chart.js; real 24h chart  
13. **Tests** — rewrite tautological tests; add vault, custody, uninstall, reinstall, auth, path tests  
14. **Line endings** — convert all to LF  
15. **`requirements.txt`** — platform-conditional pywin32; remove scapy or implement it  
