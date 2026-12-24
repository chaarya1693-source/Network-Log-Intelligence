# Repository Audit Notes

Active architecture audit summary for ForensicsOS:

- **Collectors**: Network (`dpkt` bidirectional flows + rolling `tshark`), File (`watchdog` recent downloads/creations and deletions), and USB (Windows CIM/Event Log and Linux `pyudev`).
- **Evidence Vault**: `evidence/vault.py` maintains immutable copies, SHA-256 verification, `HashRecord`, and `CustodyEntry` logs.
- **Ingest Pipeline**: All collectors route through `forensics_core/ingest.py` (`parse -> normalize -> validate -> burst dedup -> save`).
- **AI Anomaly Detection**: Unsupervised ensemble (`IsolationForest`, `Autoencoder`, `LOF`, `OneClassSVM`, `StatisticalBaseline`) over `DeviceWindow` features with time-ordered validation splits and evaluation-only labeling (`lab/anomaly_log.csv`).
- **Authentication & API**: Django built-in session auth protects all dashboard and admin routes; `/api/` supports token and authenticated session access.
- **Scope Removals**: Legacy Android, case management, malware-indicator, and DoS/DDoS/protection modules have been removed.
