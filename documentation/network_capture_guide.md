# Network Capture & Hotspot Monitoring Guide — 

This document explains live rolling capture on Windows Mobile Hotspot / loopback interfaces, offline PCAP/PCAPNG ingestion, bidirectional flow aggregation, and privacy boundaries.

---

## 1. Live Rolling Capture Configuration (`config/settings.yaml`)

Under `network_monitoring:` in `config/settings.yaml`:
```yaml
network_monitoring:
  live_capture_enabled: false
  live_interface: "Loopback"
  allowed_interfaces:
    - "Loopback"
    - "lo"
    - "\\Device\\NPF_Loopback"
    # Add your Windows Mobile Hotspot adapter name here, e.g.:
    # - "Local Area Connection* 10"
  hotspot_subnet: "192.168.137.0/24"
  gateway_ip: "192.168.137.1"
  rolling_seconds: 10
  ring_files: 50
  ring_buffer_dir: "evidence/ring_buffer"
  live_snaplen: 1500
  capture_http_bodies: false
  http_body_max_bytes: 4096
  http_body_retention_days: 7
  http_bodies_dir: "evidence/http_bodies"
```

### Windows Hotspot & Npcap Setup
1. **Install Npcap / Wireshark**: `NetworkCollector` auto-discovers `tshark.exe` / `dumpcap.exe` in `C:\Program Files\Wireshark\` (or via `PATH`).
2. **Enable Windows Mobile Hotspot**: Windows assigns `192.168.137.0/24` with gateway `192.168.137.1`. Find the hotspot adapter name (`tshark -D` in PowerShell) and add it to `allowed_interfaces` and `live_interface`.
3. **Run as Administrator**: Live packet capture on Windows requires an elevated Administrator PowerShell (and Npcap installed). Interfaces not listed in `allowed_interfaces` are refused by `_is_interface_allowed()`.
4. **Rolling Ring Buffer**: Live capture invokes:
   ```text
   tshark -i <iface> -s <live_snaplen> -b duration:<rolling_seconds> -b files:<ring_files> -w <dir>/capture.pcap
   ```
   The default `live_snaplen` is `1500` so DNS query names, TLS ClientHello SNI, and plaintext HTTP headers are preserved without saving full HTTP payloads unless `capture_http_bodies: true`. Completed ring files are imported into SQLite (`NetworkFlow` + `Event`) continuously. When `score_live` raises an alert, the relevant ring-buffer PCAP is preserved into the immutable evidence vault (`evidence/original_logs/<EVD-id>/`) with SHA-256 and `CustodyEntry` history.

---

## 2. Offline PCAP/PCAPNG Import

```python
from collectors.network_collector import NetworkCollector

collector = NetworkCollector({})
collector.initialize()
stored_count = collector.import_pcap("test_data/network_samples/sample_traffic.pcap")
```

In daemon mode, `NetworkCollector` also watches `test_data/network_samples/` for newly placed `.pcap` / `.pcapng` files.

---

## 3. Metadata, Domain/HTTP Visibility, Bidirectional Flows & Device Identity
- **Domain & Plaintext HTTP Metadata (`live_snaplen: 1500`)**: Captures IPv4/IPv6 headers, ports, TCP flags (`SYN`, `ACK`, `FIN`, `RST`, `PSH`, `URG`), Ethernet MACs (`eth.src`, `eth.dst`), UDP/53 DNS query names, TLS ClientHello SNI (`tls.handshake.extensions_server_name`), and plaintext HTTP (port 80) metadata (method, host, URI path with sensitive query values redacted, status code, user agent, content type).
- **Optional Plaintext HTTP Body Capture (`capture_http_bodies: false` by default)**: When explicitly enabled, captures only plaintext HTTP (port 80) payloads, truncates at `http_body_max_bytes` (default 4096 bytes), redacts `Authorization`, `Cookie`, `Set-Cookie` headers and any form/JSON field matching `password|passwd|token|secret|otp`, automatically deletes files older than `http_body_retention_days` (default 7), and acquires retained bodies through the evidence vault.
- **Bidirectional 5-Tuple Aggregation (`_build_flows`)**: Groups packets by sorted endpoint 5-tuple; the initiator (first packet or pure `SYN` sender) defines the forward direction, populating both `packets_fwd`/`bytes_fwd` and `packets_bwd`/`bytes_bwd`.
- **MAC + IP Resolution (`devices/resolver.py`)**: Resolves the client inside `hotspot_subnet` (excluding `gateway_ip`) by MAC first, falling back to a 2-hour IP trust window with an IP-reassignment guard.

---

## 4. Privacy & Forensic Boundaries
- **Authorized Networks Only**: Only loopback or explicitly allow-listed lab/hotspot interfaces may be captured.
- **HTTPS Is Never Decrypted**: TLS/HTTPS request paths, headers, and payloads are **not** visible and no decryption is ever attempted. Only domain names observed in DNS queries and TLS ClientHello SNI are recorded.
- **No Credential Harvesting**: Sensitive query parameters, auth/cookie headers, and password/token/secret/OTP fields are redacted before persistence.
