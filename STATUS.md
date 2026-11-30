# Project Status

**Last updated:** 2026-11-30  
**Current phase:** Phase A complete; ready to begin Phase B (Linux port)

## Phase Summary

| Phase | Scope | Status | Verification |
|---|---|---|---|
| Audit | Verify 17 code-audit defects | Complete | [AUDIT.md](AUDIT.md) |
| Phase A | Stabilize Stage 1 (ingest, vault, collectors, security, vendor assets, tests, LF) | Complete | `pytest tests/` — 43 passed, 0 failed |
| Phase B | Linux port (requirements split, `pyudev` USB collector, `.sh` scripts, systemd, Makefile) | Pending | — |
| Phase C | Stage 2: Digital Forensics (cases, findings, PDF/APK/YARA extractors, correlation, reports) | Pending | — |
| Phase D | Data pipeline + Stage 3 AI (CIC-IDS2017, IF/RF/LSTM-GRU, MLflow, risk & alerts) | Pending | — |
| Phase E | HPC (`hpc/sequential.py`, `mpi_pipeline.py`, benchmarks, SLURM for Param Rudra) | Pending | — |
| Phase F | Stage 4: DoS/DDoS detection & lab-only mitigation | Pending | — |
| Phase G | Integration, dashboard completeness, Expo mobile client, E2E test | Pending | — |
| Phase H | Documentation & truthfulness pass | Pending | — |

## Unverified / Pending Hardware & Platform Items (Phase A)
- **Windows USBCollector (`collectors/usb_collector.py`)**: `_read_new_events()` tested with mocked `win32evtlog`; real Windows `Kernel-PnP` channel capture and `EvtSubscribe` rewrite are **UNVERIFIED** on hardware (Linux `pyudev` collector will be implemented in Phase B).
- **AndroidCollector (`collectors/android_collector.py`)**: snapshot, install, uninstall, reinstall, and DB persistence verified via mocked `adb` subprocess; live Android emulator capture is **UNVERIFIED** in this session.
- **NetworkCollector live capture (`_live_capture_cycle`)**: `tshark` is not installed in this environment (`tshark=not found`); offline PCAP parsing & flow aggregation via `dpkt` are verified, while live `tshark` capture is **UNVERIFIED**.
- **Line endings & path hygiene**: 51 files converted to LF; `git grep` for `D:/Aarya` and `C:\Users` clean across source/scripts/config.
