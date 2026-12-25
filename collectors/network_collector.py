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
import re
import socket
import struct
import subprocess
import time
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, Iterator, List, Optional, Tuple
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from collectors.base_collector import BaseCollector

logger = logging.getLogger('collectors')

# Default loopback interfaces allowed when allowed_interfaces is not configured
DEFAULT_ALLOWED_INTERFACES = [
    'lo',
    'lo0',
    'Loopback Pseudo-Interface 1',
    'Adapter for loopback traffic capture',
]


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


def _safe_mac(mac_bytes) -> str:
    """Convert 6-byte Ethernet MAC address to lowercase colon-separated string."""
    try:
        if mac_bytes and len(mac_bytes) == 6:
            return ':'.join(f'{b:02x}' for b in mac_bytes)
    except Exception:
        pass
    return ''


def _normalize_mac(mac_str: str) -> str:
    """Normalize MAC string to lowercase colon-separated format."""
    cleaned = (mac_str or '').strip().lower().replace('-', ':')
    return cleaned if len(cleaned) == 17 and cleaned.count(':') == 5 else ''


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


_SENSITIVE_FIELD_RE = re.compile(r'(password|passwd|token|secret|otp)', re.IGNORECASE)
_SENSITIVE_HEADERS = {'authorization', 'cookie', 'set-cookie'}
_HTTP_METHODS = ('GET', 'POST', 'PUT', 'DELETE', 'HEAD', 'OPTIONS', 'PATCH')


def sanitize_http_uri(raw_uri: str) -> str:
    """Strip values of sensitive query parameters from an HTTP URI."""
    if not raw_uri or '?' not in raw_uri:
        return (raw_uri or '').strip()[:512]
    try:
        parts = urlsplit(raw_uri.strip())
        if not parts.query:
            return raw_uri.strip()[:512]
        pairs = parse_qsl(parts.query, keep_blank_values=True)
        clean_pairs = [
            (k, 'REDACTED' if _SENSITIVE_FIELD_RE.search(k) else v)
            for k, v in pairs
        ]
        rebuilt = urlunsplit((parts.scheme, parts.netloc, parts.path, urlencode(clean_pairs), parts.fragment))
        return rebuilt[:512]
    except Exception:
        return raw_uri.split('?', 1)[0][:512]


def redact_http_payload(raw_payload: bytes, max_bytes: int = 4096) -> bytes:
    """
    Redact Authorization, Cookie, Set-Cookie headers and sensitive form/JSON
    fields (password/passwd/token/secret/otp), then truncate to `max_bytes`.
    """
    if not raw_payload:
        return b''
    text = raw_payload.decode('latin-1', errors='replace')
    sep = '\r\n\r\n' if '\r\n\r\n' in text else ('\n\n' if '\n\n' in text else None)
    if sep is not None:
        header_block, body = text.split(sep, 1)
    else:
        header_block, body = text, ''

    line_sep = '\r\n' if '\r\n' in header_block else '\n'
    redacted_headers = []
    for line in header_block.split(line_sep):
        if ':' in line:
            name, _, val = line.partition(':')
            if name.strip().lower() in _SENSITIVE_HEADERS:
                redacted_headers.append(f'{name}: [REDACTED]')
                continue
        redacted_headers.append(line)

    if body:
        # Redact form-encoded k=v pairs matching sensitive names
        body = re.sub(
            r'(?i)\b([a-z0-9_.-]*(?:password|passwd|token|secret|otp)[a-z0-9_.-]*)=([^&\s]+)',
            r'\1=[REDACTED]',
            body,
        )
        # Redact simple JSON string fields matching sensitive names
        body = re.sub(
            r'(?i)("[a-z0-9_.-]*(?:password|passwd|token|secret|otp)[a-z0-9_.-]*"\s*:\s*)"[^"]*"',
            r'\1"[REDACTED]"',
            body,
        )

    combined = line_sep.join(redacted_headers) + (sep + body if sep is not None else '')
    return combined.encode('utf-8', errors='replace')[: max(0, int(max_bytes))]


def _extract_tls_sni(payload: bytes) -> str:
    """Extract Server Name Indication (SNI) from a TLS ClientHello without decrypting."""
    try:
        if len(payload) < 43:
            return ''
        # TLS Handshake record (0x16), major version 0x03
        if payload[0] != 0x16 or payload[1] != 0x03:
            return ''
        record_len = struct.unpack('!H', payload[3:5])[0]
        hs = payload[5:5 + record_len]
        if len(hs) < 38 or hs[0] != 0x01:  # ClientHello
            return ''
        pos = 4 + 2 + 32  # handshake header + client_version + random
        if pos >= len(hs):
            return ''
        sid_len = hs[pos]
        pos += 1 + sid_len
        if pos + 2 > len(hs):
            return ''
        cs_len = struct.unpack('!H', hs[pos:pos + 2])[0]
        pos += 2 + cs_len
        if pos >= len(hs):
            return ''
        comp_len = hs[pos]
        pos += 1 + comp_len
        if pos + 2 > len(hs):
            return ''
        ext_total = struct.unpack('!H', hs[pos:pos + 2])[0]
        pos += 2
        ext_end = min(len(hs), pos + ext_total)
        while pos + 4 <= ext_end:
            ext_type, ext_len = struct.unpack('!HH', hs[pos:pos + 4])
            pos += 4
            if ext_type == 0x0000 and pos + 5 <= ext_end:  # server_name
                list_len = struct.unpack('!H', hs[pos:pos + 2])[0]
                sp = pos + 2
                sp_end = min(pos + ext_len, sp + list_len)
                while sp + 3 <= sp_end:
                    name_type = hs[sp]
                    name_len = struct.unpack('!H', hs[sp + 1:sp + 3])[0]
                    sp += 3
                    if name_type == 0 and sp + name_len <= sp_end:
                        return hs[sp:sp + name_len].decode('ascii', errors='ignore').strip().lower()
                    sp += name_len
                return ''
            pos += ext_len
    except Exception:
        return ''
    return ''


def _extract_http_metadata(
    payload: bytes,
    src_port: Optional[int],
    dst_port: Optional[int],
) -> Optional[dict]:
    """Parse plaintext HTTP request/response metadata (never HTTPS / port 443)."""
    if not payload or src_port == 443 or dst_port == 443:
        return None
    # Restrict plaintext parsing to HTTP traffic on port 80 (or clearly plaintext HTTP/1.x)
    if src_port != 80 and dst_port != 80:
        return None
    try:
        head = payload[:4096].decode('latin-1', errors='replace')
        sep = '\r\n\r\n' if '\r\n\r\n' in head else ('\n\n' if '\n\n' in head else '')
        header_part = head.split(sep, 1)[0] if sep else head
        lines = header_part.replace('\r\n', '\n').split('\n')
        if not lines:
            return None
        first = lines[0].strip()
        meta: dict = {}
        if ' HTTP/1.' in first:
            parts = first.split(' ')
            if len(parts) >= 2 and parts[0] in _HTTP_METHODS:
                meta['method'] = parts[0]
                meta['uri'] = sanitize_http_uri(parts[1])
            else:
                return None
        elif first.startswith('HTTP/1.'):
            parts = first.split(' ')
            if len(parts) >= 2 and parts[1].isdigit():
                meta['status_code'] = int(parts[1])
            else:
                return None
        else:
            return None

        for line in lines[1:]:
            if ':' not in line:
                continue
            k, _, v = line.partition(':')
            kl = k.strip().lower()
            vl = v.strip()
            if kl == 'host':
                meta['host'] = vl[:255]
            elif kl == 'user-agent':
                meta['user_agent'] = vl[:255]
            elif kl == 'content-type':
                meta['content_type'] = vl[:128]
        return meta if meta else None
    except Exception:
        return None


def cleanup_expired_http_bodies(base_dir: Path, retention_days: int) -> int:
    """Remove stored HTTP body capture artifacts older than `retention_days`."""
    if not base_dir.exists() or retention_days <= 0:
        return 0
    cutoff = time.time() - (retention_days * 86400)
    removed = 0
    for f in base_dir.glob('*.http'):
        try:
            if f.is_file() and f.stat().st_mtime < cutoff:
                f.unlink()
                removed += 1
        except OSError:
            pass
    return removed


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
                    'src_mac': '', 'dst_mac': '',
                    'src_port': None, 'dst_port': None,
                    'protocol': 'unknown',
                    'packet_length': len(buf),
                    'tcp_flags': '',
                    'dns_query': '',
                    'tls_sni': '',
                    'http_meta': None,
                    'http_raw_payload': b'',
                }
                try:
                    eth = dpkt.ethernet.Ethernet(buf)
                    record['src_mac'] = _safe_mac(getattr(eth, 'src', b''))
                    record['dst_mac'] = _safe_mac(getattr(eth, 'dst', b''))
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
                            payload = bytes(tcp.data or b'')
                            if payload:
                                sni = _extract_tls_sni(payload)
                                if sni:
                                    record['tls_sni'] = sni
                                else:
                                    hm = _extract_http_metadata(payload, tcp.sport, tcp.dport)
                                    if hm:
                                        record['http_meta'] = hm
                                        if tcp.sport == 80 or tcp.dport == 80:
                                            record['http_raw_payload'] = payload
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
            '-e', 'eth.src', '-e', 'eth.dst',
            '-e', 'ip.src', '-e', 'ip.dst',
            '-e', 'tcp.srcport', '-e', 'tcp.dstport',
            '-e', 'udp.srcport', '-e', 'udp.dstport',
            '-e', 'ip.proto',
            '-e', 'tcp.flags',
            '-e', 'dns.qry.name',
            '-e', 'tls.handshake.extensions_server_name',
            '-e', 'http.request.method',
            '-e', 'http.host',
            '-e', 'http.request.uri',
            '-e', 'http.response.code',
            '-e', 'http.user_agent',
            '-e', 'http.content_type',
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

            sp_int = int(src_port) if src_port else None
            dp_int = int(dst_port) if dst_port else None
            http_meta = None
            if sp_int != 443 and dp_int != 443:
                hm: dict = {}
                if _first('http.request.method'):
                    hm['method'] = _first('http.request.method')
                if _first('http.host'):
                    hm['host'] = _first('http.host')[:255]
                if _first('http.request.uri'):
                    hm['uri'] = sanitize_http_uri(_first('http.request.uri'))
                if _first('http.response.code'):
                    try:
                        hm['status_code'] = int(_first('http.response.code'))
                    except ValueError:
                        pass
                if _first('http.user_agent'):
                    hm['user_agent'] = _first('http.user_agent')[:255]
                if _first('http.content_type'):
                    hm['content_type'] = _first('http.content_type')[:128]
                if hm:
                    http_meta = hm

            yield {
                'frame_number': frame_num,
                'timestamp': ts,
                'src_ip': _first('ip.src'),
                'dst_ip': _first('ip.dst'),
                'src_mac': _normalize_mac(_first('eth.src')),
                'dst_mac': _normalize_mac(_first('eth.dst')),
                'src_port': sp_int,
                'dst_port': dp_int,
                'protocol': protocol,
                'packet_length': int(_first('frame.len') or 0),
                'tcp_flags': str(_first('tcp.flags') or ''),
                'dns_query': _first('dns.qry.name'),
                'tls_sni': (_first('tls.handshake.extensions_server_name') or '').strip().lower(),
                'http_meta': http_meta,
                'http_raw_payload': b'',
            }
    except Exception as exc:
        logger.warning(f"_parse_pcap_tshark: failed: {exc}")


# ---------------------------------------------------------------------------
# Flow aggregation (direction-independent 5-tuple, initiator = forward)
# ---------------------------------------------------------------------------

Endpoint = Tuple[str, Optional[int]]
FlowKey = Tuple[Endpoint, Endpoint, str]  # sorted endpoints + proto


def _endpoint_sort_key(ep: Endpoint) -> Tuple[str, int]:
    return (ep[0] or '', ep[1] if ep[1] is not None else -1)


def _build_flows(packets: List[dict]) -> List[dict]:
    """
    Aggregate per-packet records into bidirectional 5-tuple flows.

    Uses a direction-independent canonical key (sorted endpoints + protocol).
    The initiator (first packet, or the TCP pure-SYN sender if seen) is forward;
    the peer is backward. Populates packets_fwd, bytes_fwd, packets_bwd,
    bytes_bwd, fwd_packet_len_mean, bwd_packet_len_mean, src_mac, dst_mac,
    and dns_queries.
    """
    flows: Dict[FlowKey, dict] = {}

    for pkt in packets:
        src_ep: Endpoint = (pkt.get('src_ip', ''), pkt.get('src_port'))
        dst_ep: Endpoint = (pkt.get('dst_ip', ''), pkt.get('dst_port'))
        if _endpoint_sort_key(src_ep) <= _endpoint_sort_key(dst_ep):
            canon_key: FlowKey = (src_ep, dst_ep, pkt.get('protocol', 'unknown'))
        else:
            canon_key = (dst_ep, src_ep, pkt.get('protocol', 'unknown'))

        ts = pkt.get('timestamp')
        pkt_len = int(pkt.get('packet_length', 0))
        flags_str = pkt.get('tcp_flags', '') or ''
        flag_tokens = {f.strip() for f in flags_str.split(',') if f.strip()}
        is_pure_syn = ('SYN' in flag_tokens and 'ACK' not in flag_tokens)

        if canon_key not in flows:
            flows[canon_key] = {
                'src_ip': src_ep[0],
                'dst_ip': dst_ep[0],
                'src_port': src_ep[1],
                'dst_port': dst_ep[1],
                'src_mac': pkt.get('src_mac', ''),
                'dst_mac': pkt.get('dst_mac', ''),
                'protocol': pkt.get('protocol', 'unknown'),
                'flow_start': ts,
                'flow_end': ts,
                'packets_fwd': 0,
                'bytes_fwd': 0,
                'packets_bwd': 0,
                'bytes_bwd': 0,
                'tcp_flags_set': set(),
                'dns_queries_set': set(),
                'tls_sni_set': set(),
                'http_metadata_list': [],
                'http_raw_payloads': [],
                'saw_syn_initiator': is_pure_syn,
                'state': 'unknown',
            }

        flow = flows[canon_key]
        if ts:
            if flow['flow_start'] is None or ts < flow['flow_start']:
                flow['flow_start'] = ts
            if flow['flow_end'] is None or ts > flow['flow_end']:
                flow['flow_end'] = ts

        # If a pure SYN arrives from the reverse endpoint before any SYN initiator was locked,
        # swap forward and backward so the SYN sender is forward.
        fwd_ep: Endpoint = (flow['src_ip'], flow['src_port'])
        if is_pure_syn and not flow['saw_syn_initiator'] and src_ep != fwd_ep:
            flow['src_ip'], flow['dst_ip'] = flow['dst_ip'], flow['src_ip']
            flow['src_port'], flow['dst_port'] = flow['dst_port'], flow['src_port']
            flow['src_mac'], flow['dst_mac'] = flow['dst_mac'], flow['src_mac']
            flow['packets_fwd'], flow['packets_bwd'] = flow['packets_bwd'], flow['packets_fwd']
            flow['bytes_fwd'], flow['bytes_bwd'] = flow['bytes_bwd'], flow['bytes_fwd']
            flow['saw_syn_initiator'] = True
            fwd_ep = (flow['src_ip'], flow['src_port'])

        if src_ep == fwd_ep:
            flow['packets_fwd'] += 1
            flow['bytes_fwd'] += pkt_len
            if not flow['src_mac'] and pkt.get('src_mac'):
                flow['src_mac'] = pkt['src_mac']
            if not flow['dst_mac'] and pkt.get('dst_mac'):
                flow['dst_mac'] = pkt['dst_mac']
        else:
            flow['packets_bwd'] += 1
            flow['bytes_bwd'] += pkt_len
            if not flow['dst_mac'] and pkt.get('src_mac'):
                flow['dst_mac'] = pkt['src_mac']
            if not flow['src_mac'] and pkt.get('dst_mac'):
                flow['src_mac'] = pkt['dst_mac']

        flow['tcp_flags_set'].update(flag_tokens)
        if pkt.get('dns_query'):
            flow['dns_queries_set'].add(pkt['dns_query'].strip().lower())
        if pkt.get('tls_sni'):
            flow['tls_sni_set'].add(pkt['tls_sni'].strip().lower())
        if pkt.get('http_meta') and len(flow['http_metadata_list']) < 20:
            flow['http_metadata_list'].append(dict(pkt['http_meta']))
        if pkt.get('http_raw_payload') and len(flow['http_raw_payloads']) < 5:
            flow['http_raw_payloads'].append(pkt['http_raw_payload'])

    result = []
    for flow in flows.values():
        start = flow['flow_start']
        end = flow['flow_end']
        duration = (end - start).total_seconds() if (start and end and end > start) else 0.0
        flag_set = flow.pop('tcp_flags_set')
        dns_set = flow.pop('dns_queries_set')
        sni_set = flow.pop('tls_sni_set')
        http_list = flow.pop('http_metadata_list')
        http_raws = flow.pop('http_raw_payloads')
        flow.pop('saw_syn_initiator', None)

        state = 'unknown'
        if 'SYN' in flag_set and 'ACK' not in flag_set:
            state = 'syn_sent'
        elif 'FIN' in flag_set:
            state = 'fin_wait'
        elif 'RST' in flag_set:
            state = 'closed'
        elif 'ACK' in flag_set:
            state = 'established'

        pf = flow['packets_fwd']
        pb = flow['packets_bwd']
        flow['fwd_packet_len_mean'] = round(flow['bytes_fwd'] / pf, 2) if pf > 0 else 0.0
        flow['bwd_packet_len_mean'] = round(flow['bytes_bwd'] / pb, 2) if pb > 0 else 0.0
        flow['tcp_flags'] = ','.join(sorted(flag_set))
        flow['dns_queries'] = sorted(dns_set)
        flow['tls_sni'] = sorted(sni_set)
        flow['http_metadata'] = http_list
        flow['http_raw_payloads'] = http_raws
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
        net_cfg = config.get('network_monitoring', {}) if isinstance(config.get('network_monitoring'), dict) else {}
        project_root = Path(config.get('project_root') or Path(__file__).resolve().parent.parent)
        self._project_root = project_root
        self._samples_dir = project_root / 'test_data' / 'network_samples'
        self._tshark = get_tshark_path(config.get('tshark_path'))
        self._flow_aggregation = config.get('flow_aggregation', True)
        self._per_packet_events = config.get('per_packet_events', False)
        self._live_capture_enabled = config.get(
            'live_capture_enabled', net_cfg.get('live_capture_enabled', False)
        )
        self._live_interface = config.get(
            'live_interface', net_cfg.get('live_interface', 'lo')
        )
        self._allowed_interfaces = list(
            config.get('allowed_interfaces', net_cfg.get('allowed_interfaces', DEFAULT_ALLOWED_INTERFACES))
        )
        self._hotspot_subnet = config.get(
            'hotspot_subnet', net_cfg.get('hotspot_subnet', '192.168.137.0/24')
        )
        self._gateway_ip = config.get(
            'gateway_ip', net_cfg.get('gateway_ip', '192.168.137.1')
        )
        self._rolling_seconds = int(config.get('rolling_seconds', net_cfg.get('rolling_seconds', 10)))
        self._ring_files = int(config.get('ring_files', net_cfg.get('ring_files', 50)))
        ring_rel = config.get('ring_buffer_dir', net_cfg.get('ring_buffer_dir', 'evidence/ring_buffer'))
        self._ring_dir = Path(ring_rel) if Path(ring_rel).is_absolute() else (project_root / ring_rel)
        self._capture_http_bodies = bool(
            config.get('capture_http_bodies', net_cfg.get('capture_http_bodies', False))
        )
        self._http_body_max_bytes = int(
            config.get('http_body_max_bytes', net_cfg.get('http_body_max_bytes', 4096))
        )
        self._http_body_retention_days = int(
            config.get('http_body_retention_days', net_cfg.get('http_body_retention_days', 7))
        )
        hb_rel = config.get('http_bodies_dir', net_cfg.get('http_bodies_dir', 'evidence/http_bodies'))
        self._http_bodies_dir = Path(hb_rel) if Path(hb_rel).is_absolute() else (project_root / hb_rel)
        default_snap = 0 if self._capture_http_bodies else 1500
        self._live_snaplen = int(config.get('live_snaplen', net_cfg.get('live_snaplen', default_snap)))
        self._live_packet_limit = int(config.get('live_packet_limit', net_cfg.get('default_packet_limit', 10000)))
        self._imported_ring_files: set = set()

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

    def _is_interface_allowed(self, iface: str) -> bool:
        """Check `iface` against configured allowed_interfaces allow-list."""
        if not iface:
            return False
        if os.name == 'nt':
            allowed_lower = {a.lower() for a in self._allowed_interfaces}
            return iface.lower() in allowed_lower
        return iface in self._allowed_interfaces

    def _build_rolling_cmd(self, iface: str, out_pattern: Path) -> List[str]:
        """Build rolling ring-buffer tshark command sized for headers, DNS, TLS SNI, and HTTP metadata."""
        return [
            str(self._tshark),
            '-i', iface,
            '-s', str(self._live_snaplen),
            '-b', f'duration:{self._rolling_seconds}',
            '-b', f'files:{self._ring_files}',
            '-w', str(out_pattern),
        ]

    def _process_completed_ring_files(self) -> int:
        """Import any completed ring-buffer PCAPs (all except the newest active file)."""
        if not self._ring_dir.exists():
            return 0
        pcaps = sorted(
            self._ring_dir.glob('*.pcap*'),
            key=lambda p: p.stat().st_mtime,
        )
        if len(pcaps) <= 1:
            return 0
        total = 0
        for finished in reversed(pcaps[:-1]):
            key = str(finished.resolve())
            if key in self._imported_ring_files:
                continue
            if finished.stat().st_size > 0:
                total += self.import_pcap(key, acquire_vault=False)
            self._imported_ring_files.add(key)
        return total

    def _live_capture_cycle(self):
        """
        Run continuous rolling tshark capture on an allow-listed interface,
        importing each completed ring-buffer PCAP as tshark rotates files.
        """
        iface = self._live_interface
        if not self._is_interface_allowed(iface):
            self.report_error(
                f"Live capture refused on interface {iface!r}: not in allowed_interfaces "
                f"({self._allowed_interfaces}). Add the adapter to config/settings.yaml."
            )
            self._live_capture_enabled = False
            return

        if not self._tshark:
            self.report_error(
                "Live capture unavailable: tshark not found in PATH, TSHARK_PATH, "
                "or C:\\Program Files\\Wireshark\\tshark.exe"
            )
            self._live_capture_enabled = False
            return

        self._ring_dir.mkdir(parents=True, exist_ok=True)
        # Seed existing ring files so restarts skip stale captures and stream live ones immediately
        existing_ring = list(self._ring_dir.glob('*.pcap*'))
        for old_pcap in existing_ring:
            try:
                self._imported_ring_files.add(str(old_pcap.resolve()))
            except OSError:
                pass
        if existing_ring:
            logger.info(
                f"{self.name}: skipping {len(existing_ring)} pre-existing ring-buffer file(s); "
                "streaming new live captures only"
            )
        out_pattern = self._ring_dir / 'capture.pcap'
        cmd = self._build_rolling_cmd(iface, out_pattern)
        logger.info(
            f"{self.name}: starting rolling capture on {iface!r} "
            f"(duration={self._rolling_seconds}s, files={self._ring_files}, "
            f"snaplen={self._live_snaplen}, http_bodies={self._capture_http_bodies})"
        )
        proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        try:
            while self._running and self._live_capture_enabled:
                rc = proc.poll()
                if rc is not None:
                    stderr = (proc.stderr.read() if proc.stderr else '') or ''
                    lower = stderr.lower()
                    if 'no longer attached' in lower or 'interface went down' in lower:
                        logger.warning(
                            f"{self.name}: Live capture adapter detached on {iface!r}; "
                            f"waiting 5s to retry. Detail: {stderr[:200]}"
                        )
                        time.sleep(5.0)
                        if self._running and self._live_capture_enabled:
                            proc = subprocess.Popen(
                                cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True
                            )
                            continue
                        break
                    elif 'access is denied' in lower or 'permission' in lower or (
                        'npcap' in lower and 'no longer attached' not in lower
                    ):
                        self.report_error(
                            f"Live capture access denied on {iface!r}: "
                            "run as Administrator with Npcap installed (Windows) or "
                            "grant dumpcap capabilities (Linux). Detail: " + stderr[:200]
                        )
                    elif 'no such device' in lower or 'not found' in lower or 'invalid' in lower:
                        self.report_error(
                            f"Live capture interface error for {iface!r}: {stderr[:200]}"
                        )
                    else:
                        self.report_error(f"tshark exited ({rc}): {stderr[:200]}")
                    self._live_capture_enabled = False
                    break
                self._process_completed_ring_files()
                time.sleep(1.0)
        finally:
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()
            self._process_completed_ring_files()

    def import_pcap(self, filepath: str, acquire_vault: bool = True) -> int:
        """
        Import a PCAP/PCAPNG file: parse packets, aggregate flows, save to DB.
        When `acquire_vault=True` (default for explicit imports), copies into the
        evidence vault immediately; ring-buffer imports can set `acquire_vault=False`
        and preserve on alert via `preserve_ring_pcap()`.
        """
        filepath = str(Path(filepath).resolve())
        if not Path(filepath).exists():
            logger.error(f"{self.name}: PCAP not found: {filepath}")
            return 0

        sha256 = self._hash_file(filepath)

        evidence = None
        if acquire_vault:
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
        from devices.resolver import resolve_device, select_client_endpoint
        from forensics_core.ingest import ingest_event

        client_mac, client_ip = select_client_endpoint(
            flow.get('src_ip', ''),
            flow.get('dst_ip', ''),
            flow.get('src_mac', ''),
            flow.get('dst_mac', ''),
            hotspot_subnet=self._hotspot_subnet,
            gateway_ip=self._gateway_ip,
        )
        device = resolve_device(client_mac, client_ip, ts=flow.get('flow_start'))

        if self._capture_http_bodies:
            cleanup_expired_http_bodies(self._http_bodies_dir, self._http_body_retention_days)

        # NetworkFlow record
        http_meta_list = list(flow.get('http_metadata') or [])
        if self._capture_http_bodies and flow.get('http_raw_payloads'):
            if flow.get('src_port') == 80 or flow.get('dst_port') == 80:
                self._http_bodies_dir.mkdir(parents=True, exist_ok=True)
                for idx, raw_body in enumerate(flow['http_raw_payloads'][:1]):
                    redacted = redact_http_payload(raw_body, max_bytes=self._http_body_max_bytes)
                    if not redacted:
                        continue
                    tmp_path = self._http_bodies_dir / f"http_{file_hash[:8]}_{flow.get('src_port')}_{flow.get('dst_port')}_{idx}_{int(time.time() * 1000)}.http"
                    try:
                        tmp_path.write_bytes(redacted)
                        from evidence.vault import acquire
                        body_ev = acquire(
                            source_path=tmp_path,
                            collector_name=self.name,
                            source_description=(
                                f"Redacted plaintext HTTP body (port 80, capped {self._http_body_max_bytes}B) "
                                f"{flow['src_ip']}:{flow['src_port']} -> {flow['dst_ip']}:{flow['dst_port']}"
                            ),
                            evidence_type='log',
                            actor=self.name,
                        )
                        if body_ev and http_meta_list:
                            http_meta_list[0]['body_evidence_id'] = body_ev.evidence_id
                        elif body_ev:
                            http_meta_list.append({'body_evidence_id': body_ev.evidence_id})
                    except Exception as exc:
                        logger.warning(f"{self.name}: HTTP body vault acquire failed: {exc}")

        try:
            nf = NetworkFlow.objects.create(
                src_ip=flow['src_ip'] or None,
                dst_ip=flow['dst_ip'] or None,
                src_mac=flow.get('src_mac', ''),
                dst_mac=flow.get('dst_mac', ''),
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
                dns_queries=flow.get('dns_queries', []),
                tls_sni=flow.get('tls_sni', []),
                http_metadata=http_meta_list,
                device=device,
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
                'src_mac': flow.get('src_mac', ''),
                'dst_mac': flow.get('dst_mac', ''),
                'src_port': flow['src_port'],
                'dst_port': flow['dst_port'],
                'protocol': flow['protocol'],
                'duration_seconds': flow['duration_seconds'],
                'packets_fwd': flow['packets_fwd'],
                'bytes_fwd': flow['bytes_fwd'],
                'packets_bwd': flow['packets_bwd'],
                'bytes_bwd': flow['bytes_bwd'],
                'fwd_packet_len_mean': flow.get('fwd_packet_len_mean', 0.0),
                'bwd_packet_len_mean': flow.get('bwd_packet_len_mean', 0.0),
                'dns_queries': flow.get('dns_queries', []),
                'tls_sni': flow.get('tls_sni', []),
                'http_metadata': http_meta_list,
                'tcp_flags': flow['tcp_flags'],
                'state': flow['state'],
                'network_flow_id': nf.flow_id if nf else None,
            },
        }
        try:
            if device is None:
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


def preserve_ring_pcap(
    pcap_path: str | Path,
    alert=None,
    actor: str = 'NetworkCollector',
    reason: str = 'Preserved ring-buffer capture for alert investigation',
):
    """
    Acquire a ring-buffer PCAP into the evidence vault when an alert is raised,
    recording hash + chain of custody and linking its evidence_id to `alert`.
    """
    from evidence.vault import acquire

    path = Path(pcap_path)
    if not path.exists():
        logger.warning(f"preserve_ring_pcap: file not found: {path}")
        return None

    evidence = acquire(
        source_path=path,
        collector_name=actor,
        source_description=reason,
        evidence_type='pcap',
        actor=actor,
    )
    if alert is not None and evidence is not None:
        ids = list(alert.linked_evidence_ids or [])
        if evidence.evidence_id not in ids:
            ids.append(evidence.evidence_id)
            alert.linked_evidence_ids = ids
            alert.save(update_fields=['linked_evidence_ids'])
    return evidence
