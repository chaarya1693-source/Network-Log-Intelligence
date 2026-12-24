# ML Feature Schemas

This project maintains two canonical, versioned feature schemas for live unsupervised anomaly detection and flow feature extraction.

---

## 1. Per-Device 10-Second Window Schema (`WINDOW_SCHEMA_VERSION = "3.0.0"`)
Defined in `ml/behavior.py` (`WINDOW_FEATURE_NAMES`), materialized into `DeviceWindow` rows from live `NetworkFlow` and `Event` records.

| # | Feature Name | Meaning | Source | Preprocessing |
|---|---|---|---|---|
| 0 | `flows_per_sec` | Flows per second in window | `len(flows) / window_seconds` | `log1p` + `StandardScaler` |
| 1 | `bytes_per_sec` | Forward + backward bytes/s | `sum(bytes_fwd + bytes_bwd) / window_seconds` | `log1p` + `StandardScaler` |
| 2 | `unique_dst_ips` | Distinct destination IPs | `NetworkFlow.dst_ip` | `StandardScaler` |
| 3 | `unique_dst_ports` | Distinct destination ports | `NetworkFlow.dst_port` | `StandardScaler` |
| 4 | `syn_count` | Flows with TCP `SYN` flag | `NetworkFlow.tcp_flags` | `StandardScaler` |
| 5 | `failed_or_rst_ratio` | Fraction with `RST`, `syn_sent`, or `closed` | `NetworkFlow.tcp_flags`, `state` | `StandardScaler` |
| 6 | `dns_queries` | DNS query count in window | `NetworkFlow.dns_queries` / `Event.metadata` | `StandardScaler` |
| 7 | `tcp_ratio` | Fraction of TCP flows | `NetworkFlow.protocol` | `StandardScaler` |
| 8 | `udp_ratio` | Fraction of UDP flows | `NetworkFlow.protocol` | `StandardScaler` |
| 9 | `icmp_ratio` | Fraction of ICMP flows | `NetworkFlow.protocol` | `StandardScaler` |
| 10 | `usb_connected_count` | USB connect events in window | `Event(event_type='usb_connected')` | `StandardScaler` |
| 11 | `unique_domains` | Distinct DNS query names + TLS SNI values | `NetworkFlow.dns_queries`, `NetworkFlow.tls_sni` | `StandardScaler` |
| 12 | `http_request_count` | Plaintext HTTP request count (port 80) | `NetworkFlow.http_metadata` (`method`) | `StandardScaler` |
| 13 | `http_error_ratio` | Share of HTTP responses with status >= 400 | `NetworkFlow.http_metadata` (`status_code`) | `StandardScaler` |

Models saved with an older `feature_schema_version` are automatically ignored when loading.

---

## 2. Per-Flow Schema (`FEATURE_SCHEMA_VERSION = "1.0.0"`)
Defined in `ml/data/schema.py` (`FEATURE_NAMES`), extracted directly from `NetworkFlow` records (`network_flow_to_features()`).

| # | Feature Name | Meaning | `NetworkFlow` Source |
|---|---|---|---|
| 0 | `flow_duration_ms` | Flow duration in milliseconds | `duration_seconds * 1000.0` |
| 1 | `total_fwd_packets` | Forward packet count | `packets_fwd` |
| 2 | `total_bwd_packets` | Backward packet count | `packets_bwd` |
| 3 | `total_bytes_fwd` | Total forward bytes | `bytes_fwd` |
| 4 | `total_bytes_bwd` | Total backward bytes | `bytes_bwd` |
| 5 | `flow_bytes_per_sec` | Bytes per second | `(bytes_fwd + bytes_bwd) / max(duration_seconds, 1e-3)` |
| 6 | `flow_packets_per_sec` | Packets per second | `(packets_fwd + packets_bwd) / max(duration_seconds, 1e-3)` |
| 7 | `fwd_packet_len_mean` | Mean forward packet bytes | `bytes_fwd / max(packets_fwd, 1)` |
| 8 | `bwd_packet_len_mean` | Mean backward packet bytes | `bytes_bwd / max(packets_bwd, 1)` |
| 9 | `syn_flag_count` | SYN flag indicator | `1.0 if 'SYN' in tcp_flags else 0.0` |
| 10 | `ack_flag_count` | ACK flag indicator | `1.0 if 'ACK' in tcp_flags else 0.0` |
| 11 | `dst_port` | Destination port number | `dst_port or 0` |

**Standardization rule:** `FlowPreprocessor` (`ml/preprocessing.py`) fits `StandardScaler` strictly on the **training** split and persists parameters inside the saved model artifact.
