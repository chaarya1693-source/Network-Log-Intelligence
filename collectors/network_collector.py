"""
collectors/network_collector.py -- PCAP/PCAPNG import and optional live TShark capture.
Primary mode: offline PCAP analysis via dpkt (with TShark JSON fallback).
Secondary mode: live capture via TShark/dumpcap subprocess (loopback/lab only).
NEVER decrypts HTTPS or collects credentials. NEVER targets external hosts.

Improvements in this version:
  - PSH and URG TCP flags added
  - source_record_id includes file SHA-256 prefix to prevent filename collisions
  - Flow aggregation (5-tuple -> NetworkFlow records)
  - Live capture via tshark subprocess with strict loopback/lab safeguards
  - scapy removed from requirements (not used)
  - Uses centralized ingest_event() service and evidence vault
"""
from __future__ import annotations

import hashlib
import json
import logging
import os
import socket
import subprocess
import time
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, Iterator, List, Optional, Tuple

from collectors.base_collector import BaseCollector

logger = logging.getLogger('collectors')

# Private/loopback ranges allowed for live capture
_SAFE_INTERFACES = {'lo', 'lo0', 'loopback', 'any'}
# If tshark is not found, live capture is simply unavailable (not an error)


def get_tshark_path(configured_path: Optional[str] = None) -> Optional[str]:
    """Dynamically discover TShark binary from config, environment, PATH, or standard install dirs."""
    if configured_path and Path(configured_path).exists():
        return str(configured_path)
    env_path = os.environ.get('TSHARK_PATH')
    if env_path and Path(env_path).exists():
        return env_path
    import shutil
    which_path = shutil.which('tshark')
    if which_path:
        return which_path
    candidates = [
        Path('/usr/bin/tshark'),
        Path('/usr/local/bin/tshark'),
        Path(r'C:\Program Files\Wireshark\tshark.exe'),
        Path(r'C:\Program Files (x86)\Wireshark\tshark.exe'),
    ]
    for candidate in candidates:
        if candidate.exists():
            return str(candidate)
    return None


def get_dumpcap_path(configured_path: Optional[str] = None) -> Optional[str]:
    """Dynamically discover dumpcap binary (preferred for unprivileged Linux capture)."""
    if configured_path and Path(configured_path).exists():
        return str(configured_path)
    env_path = os.environ.get('DUMPCAP_PATH')
    if env_path and Path(env_path).exists():
        return env_path
    import shutil
    which_path = shutil.which('dumpcap')
    if which_path:
        return which_path
    for candidate in (Path('/usr/bin/dumpcap'), Path('/usr/local/bin/dumpcap')):
        if candidate.exists():
            return str(candidate)
    return None


def _safe_ip(addr_bytes) -> str:
    """Convert raw bytes to dotted-decimal IP string."""
    try:
        if len(addr_bytes) == 4:
            return socket.inet_ntoa(addr_bytes)
        elif len(addr_bytes) == 16:
            return socket.inet_ntop(socket.AF_INET6, addr_bytes)
    except Exception:
        pass
    return ''


def _tcp_flags_str(flags: int) -> str:
    """Convert TCP flags bitmask to comma-separated string (SYN/ACK/FIN/RST/PSH/URG)."""
    try:
        import dpkt
        parts = []
        if flags & dpkt.tcp.TH_SYN:  parts.append('SYN')
        if flags & dpkt.tcp.TH_ACK:  parts.append('ACK')
        if flags & dpkt.tcp.TH_FIN:  parts.append('FIN')
        if flags & dpkt.tcp.TH_RST:  parts.append('RST')
        if flags & dpkt.tcp.TH_PUSH: parts.append('PSH')
        if flags & dpkt.tcp.TH_URG:  parts.append('URG')
        return ','.join(parts)
    except Exception:
        return str(flags)


def _parse_pcap_dpkt(filepath: str) -> Iterator[dict]:
    """Parse PCAP file using dpkt library. Yields one dict per packet."""
    import dpkt
    with open(filepath, 'rb') as f:
        try:
            pcap = dpkt.pcap.Reader(f)
        except Exception:
            f.seek(0)
            try:
                pcap = dpkt.pcapng.Reader(f)
            except Exception as exc:
                logger.warning(f"dpkt: cannot read {filepath}: {exc}")
                return
        frame_num = 0
        try:
            for ts, buf in pcap:
                frame_num += 1
                record: dict = {
                    'frame_number': frame_num,
                    'timestamp': datetime.fromtimestamp(ts, tz=timezone.utc),
                    'src_ip': '', 'dst_ip': '',
                    'src_port': None, 'dst_port': None,
                    'protocol': 'unknown',
                    'packet_length': len(buf),
                    'tcp_flags': '',
                    'dns_query': '',
                }
                try:
                    eth = dpkt.ethernet.Ethernet(buf)
                    if isinstance(eth.data, dpkt.ip.IP):
                        ip = eth.data
                        record['src_ip'] = _safe_ip(ip.src)
                        record['dst_ip'] = _safe_ip(ip.dst)
                        if isinstance(ip.data, dpkt.tcp.TCP):
                            tcp = ip.data
                            record['protocol'] = 'TCP'
                            record['src_port'] = tcp.sport
                            record['dst_port'] = tcp.dport
                            record['tcp_flags'] = _tcp_flags_str(tcp.flags)
                        elif isinstance(ip.data, dpkt.udp.UDP):
                            udp = ip.data
                            record['protocol'] = 'UDP'
                            record['src_port'] = udp.sport
                            record['dst_port'] = udp.dport
                            try:
                                dns = dpkt.dns.DNS(udp.data)
                                if dns.qr == dpkt.dns.DNS_Q and dns.qd:
                                    record['dns_query'] = dns.qd[0].name
                            except Exception:
                                pass
                        elif isinstance(ip.data, dpkt.icmp.ICMP):
                            record['protocol'] = 'ICMP'
                    elif isinstance(eth.data, dpkt.ip6.IP6):
                        ip6 = eth.data
                        record['src_ip'] = _safe_ip(ip6.src)
                        record['dst_ip'] = _safe_ip(ip6.dst)
                        record['protocol'] = 'IPv6'
                except Exception:
                    pass
                yield record
        except Exception as exc:
            logger.warning(f"dpkt: read error in {filepath}: {exc}")


def _parse_pcap_tshark(filepath: str, tshark: Optional[str] = None) -> Iterator[dict]:
    """Parse PCAP via tshark JSON output. Fallback when dpkt fails."""
    tshark_path = tshark or get_tshark_path()
    if not tshark_path:
        logger.warning("_parse_pcap_tshark: tshark not found")
        return
    try:
        cmd = [
            tshark_path, '-r', filepath,
            '-T', 'json',
            '-e', 'frame.number',
            '-e', 'frame.time_epoch',
            '-e', 'ip.src', '-e', 'ip.dst',
            '-e', 'tcp.srcport', '-e', 'tcp.dstport',
            '-e', 'udp.srcport', '-e', 'udp.dstport',
            '-e', 'ip.proto',
            '-e', 'tcp.flags',
            '-e', 'dns.qry.name',
            '-e', 'frame.len',
        ]
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=120)
        if result.returncode != 0:
            logger.warning(f"tshark failed: {result.stderr[:200]}")
            return
        packets = json.loads(result.stdout or '[]')
        for pkt in packets:
            layers = pkt.get('_source', {}).get('layers', {})

            def _first(key):
                v = layers.get(key, [])
                return v[0] if isinstance(v, list) and v else (v or '')

            frame_num = int(_first('frame.number') or 0)
            ts_raw = _first('frame.time_epoch')
            try:
                ts = datetime.fromtimestamp(float(ts_raw), tz=timezone.utc)
            except Exception:
                ts = datetime.now(timezone.utc)

            proto_num = _first('ip.proto')
            protocol = {'6': 'TCP', '17': 'UDP', '1': 'ICMP'}.get(str(proto_num), 'unknown')

            src_port = _first('tcp.srcport') or _first('udp.srcport')
            dst_port = _first('tcp.dstport') or _first('udp.dstport')

            yield {
                'frame_number': frame_num,
                'timestamp': ts,
                'src_ip': _first('ip.src'),
                'dst_ip': _first('ip.dst'),
                'src_port': int(src_port) if src_port else None,
                'dst_port': int(dst_port) if dst_port else None,
                'protocol': protocol,
                'packet_length': int(_first('frame.len') or 0),
                'tcp_flags': str(_first('tcp.flags') or ''),
                'dns_query': _first('dns.qry.name'),
            }
    except Exception as exc:
        logger.warning(f"_parse_pcap_tshark: failed: {exc}")


# ---------------------------------------------------------------------------
# Flow aggregation
# ---------------------------------------------------------------------------

FlowKey = Tuple[str, str, Optional[int], Optional[int], str]  # src,dst,sport,dport,proto


def _build_flows(packets: List[dict]) -> List[dict]:
    """
    Aggregate per-packet records into 5-tuple flows.
    Returns list of flow dicts compatible with NetworkFlow model fields.
    """
    flows: Dict[FlowKey, dict] = {}

    for pkt in packets:
        key: FlowKey = (
            pkt.get('src_ip', ''),
            pkt.get('dst_ip', ''),
            pkt.get('src_port'),
            pkt.get('dst_port'),
            pkt.get('protocol', 'unknown'),
        )
        ts = pkt.get('timestamp')
        pkt_len = int(pkt.get('packet_length', 0))

        if key not in flows:
            flows[key] = {
                'src_ip': key[0],
                'dst_ip': key[1],
                'src_port': key[2],
                'dst_port': key[3],
                'protocol': key[4],
                'flow_start': ts,
                'flow_end': ts,
                'packets_fwd': 0,
                'bytes_fwd': 0,
                'packets_bwd': 0,
                'bytes_bwd': 0,
                'tcp_flags_set': set(),
                'state': 'unknown',
            }

        flow = flows[key]
        if ts:
            if flow['flow_start'] is None or ts < flow['flow_start']:
                flow['flow_start'] = ts
            if flow['flow_end'] is None or ts > flow['flow_end']:
                flow['flow_end'] = ts

        # Attribute to forward direction (src->dst)
        flow['packets_fwd'] += 1
        flow['bytes_fwd'] += pkt_len

        flags_str = pkt.get('tcp_flags', '')
        if flags_str:
            for f in flags_str.split(','):
                flow['tcp_flags_set'].add(f.strip())

    result = []
    for flow in flows.values():
        start = flow['flow_start']
        end = flow['flow_end']
        duration = (end - start).total_seconds() if (start and end and end > start) else 0.0
        flag_set = flow.pop('tcp_flags_set')
        # Determine state from TCP flags
        state = 'unknown'
        if 'SYN' in flag_set and 'ACK' not in flag_set:
            state = 'syn_sent'
        elif 'FIN' in flag_set:
            state = 'fin_wait'
        elif 'RST' in flag_set:
            state = 'closed'
        elif 'ACK' in flag_set:
            state = 'established'
        flow['tcp_flags'] = ','.join(sorted(flag_set))
        flow['state'] = state
        flow['duration_seconds'] = duration
        result.append(flow)

    return result


class NetworkCollector(BaseCollector):
    """
    Imports PCAP/PCAPNG files and optionally performs live capture.
    Records per-packet events and/or aggregated NetworkFlow records.
    """

    def __init__(self, config: dict):
        super().__init__(config)
        project_root = Path(config.get('project_root') or Path(__file__).resolve().parent.parent)
        self._samples_dir = project_root / 'test_data' / 'network_samples'
        self._tshark = get_tshark_path(config.get('tshark_path'))
        self._flow_aggregation = config.get('flow_aggregation', True)
        self._per_packet_events = config.get('per_packet_events', False)
        self._live_capture_enabled = config.get('live_capture_enabled', False)
        self._live_interface = config.get('live_interface', 'lo')
        self._live_duration = int(config.get('live_capture_duration_seconds', 60))
        self._live_packet_limit = int(config.get('live_packet_limit', 10000))

    @property
    def name(self) -> str:
        return 'NetworkCollector'

    def initialize(self) -> bool:
        if not self._samples_dir.exists():
            try:
                self._samples_dir.mkdir(parents=True, exist_ok=True)
            except Exception as exc:
                self.report_error(f"Cannot access network samples dir: {exc}", exc)
                return False
        logger.info(
            f"{self.name}: initialized "
            f"(tshark={'found' if self._tshark else 'not found'}, "
            f"flow_agg={self._flow_aggregation}, "
            f"per_packet={self._per_packet_events})"
        )
        return True

    def _collect_loop(self):
        """
        In continuous mode: perform live capture if enabled, else idle.
        Primary use is import_pcap() called via API or directly.
        """
        while self._running:
            if self._live_capture_enabled:
                try:
                    self._live_capture_cycle()
                except Exception as exc:
                    self.report_error(f"Live capture error: {exc}", exc)
                time.sleep(5)
            else:
                time.sleep(10)

    def _live_capture_cycle(self):
        """
        Capture one cycle of live traffic on the configured (loopback/lab) interface.
        SAFETY: refuses to capture on non-private interfaces.
        """
        iface = self._live_interface
        if iface not in _SAFE_INTERFACES:
            # Allow numeric loopback or private-range interface names
            safe_patterns = ('lo', 'loopback', 'tap', 'tun', 'docker', 'veth', 'br-')
            if not any(iface.startswith(p) for p in safe_patterns):
                self.report_error(
                    f"Live capture refused on interface {iface!r}: "
                    "only loopback and lab interfaces are allowed. "
                    "Set live_interface to 'lo' or a known lab interface."
                )
                self._live_capture_enabled = False
                return

        if not self._tshark:
            self.report_error("Live capture requires tshark; not found in PATH or TSHARK_PATH")
            self._live_capture_enabled = False
            return

        import tempfile
        with tempfile.NamedTemporaryFile(suffix='.pcap', delete=False) as tmp:
            tmp_path = tmp.name

        try:
            cmd = [
                self._tshark,
                '-i', iface,
                '-w', tmp_path,
                '-a', f'duration:{self._live_duration}',
                '-c', str(self._live_packet_limit),
            ]
            logger.info(f"{self.name}: live capture on {iface} for {self._live_duration}s")
            subprocess.run(cmd, timeout=self._live_duration + 30, check=False)
            if Path(tmp_path).stat().st_size > 0:
                count = self.import_pcap(tmp_path)
                logger.info(f"{self.name}: live capture produced {count} records")
        finally:
            try:
                os.unlink(tmp_path)
            except Exception:
                pass

    def import_pcap(self, filepath: str) -> int:
        """
        Import a PCAP/PCAPNG file: parse packets, aggregate flows, save to DB.
        Returns number of records stored (flows or packets depending on config).
        """
        filepath = str(Path(filepath).resolve())
        if not Path(filepath).exists():
            logger.error(f"{self.name}: PCAP not found: {filepath}")
            return 0

        sha256 = self._hash_file(filepath)

        # Acquire into vault (or reuse existing)
        try:
            from evidence.vault import acquire
            evidence = acquire(
                source_path=filepath,
                collector_name=self.name,
                source_description='Network capture file',
                evidence_type='pcap',
                actor=self.name,
            )
        except Exception as exc:
            logger.warning(f"{self.name}: vault acquire failed: {exc}")
            evidence = self._create_evidence_fallback(filepath, sha256)

        # Parse packets
        try:
            import dpkt  # noqa: F401
            packets = list(_parse_pcap_dpkt(filepath))
        except ImportError:
            logger.info(f"{self.name}: dpkt unavailable, using TShark")
            packets = list(_parse_pcap_tshark(filepath, self._tshark))
        except Exception as exc:
            logger.warning(f"{self.name}: dpkt failed ({exc}), trying TShark")
            packets = list(_parse_pcap_tshark(filepath, self._tshark))

        count = 0

        # Flow aggregation (default: on)
        if self._flow_aggregation and packets:
            flows = _build_flows(packets)
            for flow in flows:
                if self._store_flow(flow, filepath, sha256, evidence):
                    count += 1

        # Per-packet events (default: off)
        if self._per_packet_events:
            for pkt in packets:
                if self._store_packet_event(pkt, filepath, sha256, evidence):
                    count += 1

        # If neither mode, still emit a summary event
        if not self._flow_aggregation and not self._per_packet_events:
            count = self._store_summary_event(filepath, sha256, len(packets), evidence)

        self._increment_events(count)
        logger.info(f"{self.name}: stored {count} records from {filepath}")
        return count

    def _store_flow(self, flow: dict, filepath: str, file_hash: str, evidence) -> bool:
        """Save one aggregated flow as a NetworkFlow record + a network_flow Event."""
        import django
        import os as _os
        _os.environ.setdefault('DJANGO_SETTINGS_MODULE', 'forensics_core.settings')
        try:
            django.setup()
        except Exception:
            pass

        from database_app.models import NetworkFlow
        from forensics_core.ingest import ingest_event

        # NetworkFlow record
        try:
            nf = NetworkFlow.objects.create(
                src_ip=flow['src_ip'] or None,
                dst_ip=flow['dst_ip'] or None,
                src_port=flow['src_port'],
                dst_port=flow['dst_port'],
                protocol=flow['protocol'],
                flow_start=flow['flow_start'],
                flow_end=flow['flow_end'],
                duration_seconds=flow['duration_seconds'],
                packets_fwd=flow['packets_fwd'],
                bytes_fwd=flow['bytes_fwd'],
                packets_bwd=flow['packets_bwd'],
                bytes_bwd=flow['bytes_bwd'],
                tcp_flags=flow['tcp_flags'],
                state=flow['state'],
                evidence=evidence,
                collector_name=self.name,
                source_pcap=filepath,
            )
        except Exception as exc:
            logger.warning(f"{self.name}: NetworkFlow create failed: {exc}")
            nf = None

        # Event record
        src = f"{flow['src_ip']}:{flow['src_port']}"
        dst = f"{flow['dst_ip']}:{flow['dst_port']}"
        description = (
            f"{flow['protocol']} flow {src} -> {dst} "
            f"({flow['packets_fwd']} pkts, {flow['bytes_fwd']} bytes, "
            f"{flow['duration_seconds']:.3f}s)"
        )
        # source_record_id includes file hash to prevent filename collisions
        flow_start_tag = ''
        if flow.get('flow_start'):
            flow_start_tag = flow['flow_start'].strftime('%Y%m%dT%H%M%S')
        source_record_id = (
            f"flow:{file_hash[:8]}:{flow['src_ip']}:{flow['src_port']}:"
            f"{flow['dst_ip']}:{flow['dst_port']}:{flow['protocol']}:{flow_start_tag}"
        )

        raw = {
            'event_timestamp': flow['flow_start'] or datetime.now(timezone.utc),
            'event_type': 'network_flow',
            'source': f"pcap:{Path(filepath).name}",
            'description': description,
            'source_record_id': source_record_id,
            'collector_name': self.name,
            'metadata': {
                'src_ip': flow['src_ip'],
                'dst_ip': flow['dst_ip'],
                'src_port': flow['src_port'],
                'dst_port': flow['dst_port'],
                'protocol': flow['protocol'],
                'duration_seconds': flow['duration_seconds'],
                'packets_fwd': flow['packets_fwd'],
                'bytes_fwd': flow['bytes_fwd'],
                'tcp_flags': flow['tcp_flags'],
                'state': flow['state'],
                'network_flow_id': nf.flow_id if nf else None,
            },
        }
        try:
            device = self._get_or_create_network_device(flow.get('src_ip'))
            _, created = ingest_event(raw, evidence=evidence, device=device)
            return created
        except Exception as exc:
            self.report_error(f"Failed to store flow event: {exc}", exc)
            return False

    def _store_packet_event(self, pkt: dict, filepath: str, file_hash: str, evidence) -> bool:
        """Store one packet as an Event record."""
        import django
        import os as _os
        _os.environ.setdefault('DJANGO_SETTINGS_MODULE', 'forensics_core.settings')
        try:
            django.setup()
        except Exception:
            pass

        from forensics_core.ingest import ingest_event

        # source_record_id includes file hash to prevent filename collisions
        source_record_id = f"pcap:{file_hash[:8]}:frame{pkt['frame_number']}"
        description = (
            f"{pkt['protocol']} {pkt['src_ip']}:{pkt['src_port']} -> "
            f"{pkt['dst_ip']}:{pkt['dst_port']} ({pkt['packet_length']} bytes)"
        )
        if pkt.get('dns_query'):
            description += f" [DNS: {pkt['dns_query']}]"

        raw = {
            'event_timestamp': pkt['timestamp'],
            'event_type': 'network_packet',
            'source': f"pcap:{Path(filepath).name}",
            'description': description,
            'source_record_id': source_record_id,
            'collector_name': self.name,
            'metadata': {
                'frame_number': pkt['frame_number'],
                'src_ip': pkt['src_ip'],
                'dst_ip': pkt['dst_ip'],
                'src_port': pkt['src_port'],
                'dst_port': pkt['dst_port'],
                'protocol': pkt['protocol'],
                'packet_length': pkt['packet_length'],
                'tcp_flags': pkt['tcp_flags'],
                'dns_query': pkt.get('dns_query', ''),
            },
        }
        try:
            device = self._get_or_create_network_device(pkt.get('src_ip'))
            _, created = ingest_event(raw, evidence=evidence, device=device)
            return created
        except Exception as exc:
            self.report_error(f"Failed to store packet event: {exc}", exc)
            return False

    def _get_or_create_network_device(self, src_ip: Optional[str]):
        """Link network event to a Device (source IP or capture host)."""
        try:
            from database_app.models import Device
            if src_ip:
                dev_id = f"net:{src_ip}"
                desc = f"Network endpoint {src_ip}"
            else:
                dev_id = f"host:{socket.gethostname()}"
                desc = f"Capture host {socket.gethostname()}"
            device, _ = Device.objects.get_or_create(
                device_id=dev_id,
                defaults={'device_type': 'network_endpoint', 'description': desc},
            )
            return device
        except Exception:
            return None

    def _store_summary_event(self, filepath: str, file_hash: str,
                             packet_count: int, evidence) -> int:
        """Store a single summary event when neither flow nor packet mode is active."""
        from forensics_core.ingest import ingest_event
        source_record_id = f"pcap:{file_hash[:16]}:summary"
        raw = {
            'event_timestamp': datetime.now(timezone.utc),
            'event_type': 'network_packet',
            'source': f"pcap:{Path(filepath).name}",
            'description': f"PCAP imported: {packet_count} packets from {Path(filepath).name}",
            'source_record_id': source_record_id,
            'collector_name': self.name,
            'metadata': {'packet_count': packet_count, 'file_hash': file_hash},
        }
        try:
            _, created = ingest_event(raw, evidence=evidence)
            return 1 if created else 0
        except Exception:
            return 0

    def _create_evidence_fallback(self, filepath: str, sha256: str):
        """Create a minimal EvidenceFile without vault (fallback only)."""
        import django
        import os as _os
        _os.environ.setdefault('DJANGO_SETTINGS_MODULE', 'forensics_core.settings')
        try:
            django.setup()
        except Exception:
            pass
        from django.utils import timezone as dj_tz
        from database_app.models import EvidenceFile
        try:
            stat = Path(filepath).stat()
            evidence, _ = EvidenceFile.objects.get_or_create(
                sha256_hash=sha256,
                defaults={
                    'original_filename': Path(filepath).name,
                    'file_path': filepath,
                    'evidence_type': 'pcap',
                    'file_size': stat.st_size,
                    'acquisition_timestamp': dj_tz.now(),
                    'source_description': 'Network capture file (no vault)',
                    'acquisition_method': 'manual_import',
                    'collector_name': self.name,
                }
            )
            return evidence
        except Exception as exc:
            logger.warning(f"{self.name}: EvidenceFile fallback failed: {exc}")
            return None

    @staticmethod
    def _hash_file(filepath: str) -> str:
        h = hashlib.sha256()
        try:
            with open(filepath, 'rb') as f:
                for chunk in iter(lambda: f.read(65536), b''):
                    h.update(chunk)
        except Exception:
            pass
        return h.hexdigest()
