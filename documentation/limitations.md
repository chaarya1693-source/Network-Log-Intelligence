# Technical & Forensic Limitations

All known boundaries, non-claims, and unverified hardware/environment items are documented here.

## 1. General & Legal Boundaries
- **Not a certified forensic suite:** This is a university research/engineering project, not an ISO/IEC 17025 accredited acquisition tool.
- **Indicators, not verdicts:** All AI predictions and risk assessments are **indicators for human examination**, never proof of malware or malicious intent.
- **Anomaly score != probability:** Unsupervised anomaly scores (Isolation Forest, Autoencoder reconstruction error, LOF, One-Class SVM, MAD z-score) measure deviation from a baseline distribution; they are not calibrated posterior probabilities.

## 2. Live Network Capture & Device Identity Limitations
- **Header-only capture (`-s 96`):** Live capture records packet headers, MAC addresses, TCP flags, and DNS queries only. TLS/HTTPS payloads are never decrypted, so application-layer content inside encrypted flows is not visible.
- **MAC randomization:** Modern phones may randomize Wi-Fi MAC addresses per SSID or periodically; when a device rotates its MAC without a matching `adb_serial`, it will be tracked as a new `NET:<mac>` `Device` unless re-correlated.
- **Domain shift:** Unsupervised models trained on baseline traffic from a specific device/network degrade when network usage patterns or installed apps change significantly (requiring periodic re-training via `python -m ml.train_live`).
- **Live `tshark` capture status:** Offline PCAP parsing, bidirectional `_build_flows`, interface allow-listing, and ring-buffer PCAP vault preservation are verified in unit tests; live `tshark` capture on physical Windows Mobile Hotspot hardware is **UNVERIFIED** in this automated test environment (`tshark` requires Administrator + Npcap on Windows).

## 3. USB, Android & File Collector Limitations
- **USB Collector (Windows):** Tested via mocked `win32evtlog` (`tests/test_usb_collector.py`). Live physical USB hardware capture is **UNVERIFIED**. Enumerating a USB device does not prove file transfer.
- **Android Collector (`adb`):** Tested with mocked `adb` subprocess outputs (`tests/test_android_collector.py`, `tests/test_device_resolver.py`). Live Android emulator/device capture is **UNVERIFIED**. Polling snapshots may miss transient install/uninstall cycles faster than the poll interval. Never interacts with personal phones; `logcat` is never captured.
- **File Collector:** Monitors only `test_data/watched_downloads/`. Origin metadata relies on `user.xdg.origin.url` xattrs (Linux) or `Zone.Identifier` ADS (Windows) and is `unknown` when absent. APKs and PDFs are never executed.

- **Optional libraries:** Pure-Python fallbacks are verified for all 5 unsupervised ML models (`IsolationForest`, `Autoencoder`, `LOF`, `OCSVM`, `StatisticalBaseline`).
