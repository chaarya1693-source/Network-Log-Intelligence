"""
ml/behavior.py -- Per-device 10-second window feature extraction over live
NetworkFlow and Event rows, plus sliding-window behavior summaries.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Dict, List, Optional

WINDOW_SCHEMA_VERSION = '3.0.0'

WINDOW_FEATURE_NAMES: List[str] = [
    'flows_per_sec',
    'bytes_per_sec',
    'unique_dst_ips',
    'unique_dst_ports',
    'syn_count',
    'failed_or_rst_ratio',
    'dns_queries',
    'tcp_ratio',
    'udp_ratio',
    'icmp_ratio',
    'usb_connected_count',
    'unique_domains',
    'http_request_count',
    'http_error_ratio',
]

# Indices in WINDOW_FEATURE_NAMES that receive log1p(max(0, x)) before scaling
WINDOW_LOG1P_INDICES: List[int] = [0, 1]


def compute_device_window_features(
    flows: list,
    events: list,
    window_seconds: int = 10,
) -> Dict[str, float]:
    """Compute the canonical 14-feature dict for one per-device window."""
    dur = max(float(window_seconds), 1.0)
    n_flows = len(flows)
    total_bytes = sum(
        float((f.bytes_fwd or 0) + (f.bytes_bwd or 0))
        for f in flows
    )
    unique_dst_ips = len({f.dst_ip for f in flows if getattr(f, 'dst_ip', None)})
    unique_dst_ports = len({f.dst_port for f in flows if getattr(f, 'dst_port', None) is not None})

    syn_count = 0
    failed_or_rst = 0
    tcp_cnt = 0
    udp_cnt = 0
    icmp_cnt = 0
    domains_set = set()
    http_req_count = 0
    http_resp_count = 0
    http_err_count = 0
    flow_dns_count = 0

    for f in flows:
        flags = str(getattr(f, 'tcp_flags', '') or '').upper()
        state = str(getattr(f, 'state', '') or '').lower()
        proto = str(getattr(f, 'protocol', '') or '').upper()
        if 'SYN' in flags:
            syn_count += 1
        if 'RST' in flags or state in ('syn_sent', 'closed'):
            failed_or_rst += 1
        if proto == 'TCP':
            tcp_cnt += 1
        elif proto == 'UDP':
            udp_cnt += 1
        elif proto == 'ICMP':
            icmp_cnt += 1
        f_dns = getattr(f, 'dns_queries', None) or []
        if isinstance(f_dns, list):
            for d in f_dns:
                if d:
                    domains_set.add(str(d).strip().lower())
                    flow_dns_count += 1
        f_sni = getattr(f, 'tls_sni', None) or []
        if isinstance(f_sni, list):
            for s in f_sni:
                if s:
                    domains_set.add(str(s).strip().lower())
        f_http = getattr(f, 'http_metadata', None) or []
        if isinstance(f_http, list):
            for h in f_http:
                if not isinstance(h, dict):
                    continue
                if h.get('method'):
                    http_req_count += 1
                code = h.get('status_code')
                if isinstance(code, int):
                    http_resp_count += 1
                    if code >= 400:
                        http_err_count += 1

    dns_queries = flow_dns_count
    usb_connected_count = 0
    for ev in events:
        meta = getattr(ev, 'metadata', {}) or {}
        if meta.get('dns_queries') and isinstance(meta.get('dns_queries'), list):
            for d in meta['dns_queries']:
                if d:
                    domains_set.add(str(d).strip().lower())
            if flow_dns_count == 0:
                dns_queries += len(meta['dns_queries'])
        elif meta.get('dns_query'):
            domains_set.add(str(meta['dns_query']).strip().lower())
            if flow_dns_count == 0:
                dns_queries += 1
        if meta.get('tls_sni') and isinstance(meta.get('tls_sni'), list):
            for s in meta['tls_sni']:
                if s:
                    domains_set.add(str(s).strip().lower())
        etype = getattr(ev, 'event_type', '')
        if etype == 'usb_connected':
            usb_connected_count += 1

    denom = float(n_flows) if n_flows > 0 else 1.0
    return {
        'flows_per_sec': round(n_flows / dur, 6),
        'bytes_per_sec': round(total_bytes / dur, 4),
        'unique_dst_ips': float(unique_dst_ips),
        'unique_dst_ports': float(unique_dst_ports),
        'syn_count': float(syn_count),
        'failed_or_rst_ratio': round(failed_or_rst / denom, 6) if n_flows > 0 else 0.0,
        'dns_queries': float(dns_queries),
        'tcp_ratio': round(tcp_cnt / denom, 6) if n_flows > 0 else 0.0,
        'udp_ratio': round(udp_cnt / denom, 6) if n_flows > 0 else 0.0,
        'icmp_ratio': round(icmp_cnt / denom, 6) if n_flows > 0 else 0.0,
        'usb_connected_count': float(usb_connected_count),
        'unique_domains': float(len(domains_set)),
        'http_request_count': float(http_req_count),
        'http_error_ratio': round(http_err_count / http_resp_count, 6) if http_resp_count > 0 else 0.0,
    }


def window_dict_to_vector(feat_dict: Dict[str, float]) -> List[float]:
    """Convert a window feature dict to an ordered vector matching WINDOW_FEATURE_NAMES."""
    return [float(feat_dict.get(name, 0.0)) for name in WINDOW_FEATURE_NAMES]


def build_and_persist_device_windows(
    device=None,
    window_seconds: int = 10,
    since: Optional[datetime] = None,
) -> list:
    """
    Materialize completed `window_seconds` DeviceWindow rows from stored
    NetworkFlow and Event records. Skips windows already stored.
    """
    from database_app.models import Device, DeviceWindow, Event, NetworkFlow

    devices = [device] if device is not None else list(Device.objects.all())
    created_windows = []

    for dev in devices:
        flows_qs = NetworkFlow.objects.filter(device=dev).order_by('flow_start')
        events_qs = Event.objects.filter(device=dev).order_by('event_timestamp')
        if since is not None:
            flows_qs = flows_qs.filter(flow_start__gte=since)
            events_qs = events_qs.filter(event_timestamp__gte=since)

        flows = list(flows_qs)
        events = list(events_qs)
        timestamps = [f.flow_start for f in flows if f.flow_start] + [
            e.event_timestamp for e in events if e.event_timestamp
        ]
        if not timestamps:
            continue

        # Bucket timestamps into aligned `window_seconds` intervals
        buckets: Dict[datetime, Dict[str, list]] = {}
        for f in flows:
            if not f.flow_start:
                continue
            epoch = int(f.flow_start.timestamp())
            b_epoch = epoch - (epoch % window_seconds)
            b_start = datetime.fromtimestamp(b_epoch, tz=timezone.utc)
            buckets.setdefault(b_start, {'flows': [], 'events': []})['flows'].append(f)

        for e in events:
            if not e.event_timestamp:
                continue
            epoch = int(e.event_timestamp.timestamp())
            b_epoch = epoch - (epoch % window_seconds)
            b_start = datetime.fromtimestamp(b_epoch, tz=timezone.utc)
            buckets.setdefault(b_start, {'flows': [], 'events': []})['events'].append(e)

        for b_start in sorted(buckets.keys()):
            b_end = b_start + timedelta(seconds=window_seconds)
            if DeviceWindow.objects.filter(
                device=dev, window_start=b_start, window_seconds=window_seconds
            ).exists():
                continue
            b_flows = buckets[b_start]['flows']
            b_events = buckets[b_start]['events']
            feats = compute_device_window_features(b_flows, b_events, window_seconds=window_seconds)
            dw = DeviceWindow.objects.create(
                device=dev,
                window_start=b_start,
                window_end=b_end,
                window_seconds=window_seconds,
                features=feats,
                source_flow_ids=[f.flow_id for f in b_flows],
                source_event_ids=[e.event_id for e in b_events],
                is_scored=False,
            )
            created_windows.append(dw)

    return created_windows


def extract_behavior_windows(
    events: list,
    flows: list,
    window_minutes: int = 5,
) -> List[dict]:
    """Legacy sliding-window behavioral summary helper (kept for compatibility)."""
    if not events and not flows:
        return []

    timestamps = [e.event_timestamp for e in events] + [f.flow_start for f in flows if f.flow_start]
    if not timestamps:
        return []

    t_min = min(timestamps)
    t_max = max(timestamps)
    step = timedelta(minutes=window_minutes)
    windows: List[dict] = []
    cur = t_min

    while cur <= t_max:
        w_end = cur + step
        w_events = [e for e in events if cur <= e.event_timestamp < w_end]
        w_flows = [f for f in flows if f.flow_start and cur <= f.flow_start < w_end]

        if w_events or w_flows:
            unique_dsts = {f.dst_ip for f in w_flows if f.dst_ip}
            failed = sum(1 for f in w_flows if f.state in ('syn_sent', 'closed'))
            dns_cnt = sum(1 for e in w_events if e.metadata.get('dns_query'))
            total_bytes = sum((f.bytes_fwd or 0) + (f.bytes_bwd or 0) for f in w_flows)
            inst_dl = sum(
                1 for e in w_events
                if e.event_type in ('apk_installed', 'file_download_observed', 'apk_file_observed')
            )
            ev_times = sorted(e.event_timestamp for e in w_events)
            if len(ev_times) > 1:
                gaps = [(ev_times[i] - ev_times[i - 1]).total_seconds() for i in range(1, len(ev_times))]
                mean_iet = sum(gaps) / len(gaps)
            else:
                mean_iet = 0.0

            windows.append({
                'window_start': cur.isoformat(),
                'window_end': w_end.isoformat(),
                'connections_per_min': round(len(w_flows) / max(window_minutes, 1), 4),
                'unique_destinations': len(unique_dsts),
                'failed_connection_rate': round(failed / len(w_flows), 4) if w_flows else 0.0,
                'dns_query_rate': round(dns_cnt / max(window_minutes, 1), 4),
                'total_bytes': total_bytes,
                'mean_inter_event_seconds': round(mean_iet, 3),
                'install_or_download_count': inst_dl,
            })
        cur = w_end

    return windows
