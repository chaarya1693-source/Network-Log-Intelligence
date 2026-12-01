# Project Status

**Last updated:** 2026-11-30  
**Current phase:** Phase B complete; ready to begin Phase C (Stage 2: Digital Forensics)

## Phase Summary

| Phase | Scope | Status | Verification |
|---|---|---|---|
| Audit | Verify 17 code-audit defects | Complete | [AUDIT.md](AUDIT.md) |
| Phase A | Stabilize Stage 1 (ingest, vault, collectors, security, vendor assets, tests, LF) | Complete | `pytest tests/` — 43 passed, 0 failed |
| Phase B | Linux port (requirements split, `pyudev` USB collector, `.sh` scripts, systemd, Makefile, CI) | Complete (unit-tested on Windows; Ubuntu 24.04 VM & Python 3.12/3.13 pending CI/Linux run) | `pytest tests/` — 47 passed, 0 failed |
| Phase C | Stage 2: Digital Forensics (cases, findings, PDF/APK/YARA extractors, correlation, reports) | Pending | — |
| Phase D | Data pipeline + Stage 3 AI (CIC-IDS2017, IF/RF/LSTM-GRU, MLflow, risk & alerts) | Pending | — |
| Phase E | HPC (`hpc/sequential.py`, `mpi_pipeline.py`, benchmarks, SLURM for Param Rudra) | Pending | — |
| Phase F | Stage 4: DoS/DDoS detection & lab-only mitigation | Pending | — |
| Phase G | Integration, dashboard completeness, Expo mobile client, E2E test | Pending | — |
| Phase H | Documentation & truthfulness pass | Pending | — |

## Unverified / Pending Hardware & Platform Items
- **Ubuntu 24.04 fresh VM (`scripts/install_requirements.sh && make test`) & Python 3.12/3.13**: **UNVERIFIED** locally (this session runs on Windows 11 / Python 3.14.2); `.github/workflows/ci.yml` is configured to run Python 3.12 and 3.13 on `ubuntu-24.04`.
- **Linux USBCollector (`collectors/usb_collector_linux.py`)**: `add`/`remove` pairing, duration calculation, kernel backfill parsing, and platform factory verified via injected `FakeUSBEventSource`; live `pyudev` + physical USB stick capture is **UNVERIFIED** on hardware.
- **Windows USBCollector (`collectors/usb_collector.py`)**: `EvtSubscribe`/`EvtRender` XML parsing and `_read_new_events()` verified via mocks; live Windows USB hardware capture is **UNVERIFIED**.
- **AndroidCollector (`collectors/android_collector.py`)**: verified via mocked `adb` subprocess; live Android emulator capture is **UNVERIFIED**.
- **NetworkCollector live capture (`_live_capture_cycle`)**: `tshark` is not installed in this environment; offline PCAP parsing & flow aggregation via `dpkt` are verified, while live `tshark`/`dumpcap` capture is **UNVERIFIED**.
