"""
ml/anomaly_classifier.py -- Explainable rule-assisted anomaly type classification,
human-readable tagging, and attack-priority weighting for unsupervised indicators.

All outputs are INDICATORS requiring human review, never automatic verdicts.
"""
from __future__ import annotations

from typing import Any, Dict, List, Optional


# Canonical anomaly categories ordered by attack priority (high weightage first).
ANOMALY_TYPES = [
    'DoS / SYN Flood',
    'DoS / Traffic Flood',
    'ICMP Flood',
    'Port Scan',
    'Network Sweep',
    'HTTP Attack / Error Spike',
    'DNS Query Burst',
    'Bandwidth Spike',
    'Behavioral Outlier',
]

# Attack category weightage multiplier / additive boost used for prioritization.
ATTACK_WEIGHTS: Dict[str, float] = {
    'DoS / SYN Flood': 30.0,
    'DoS / Traffic Flood': 26.0,
    'ICMP Flood': 25.0,
    'Port Scan': 20.0,
    'Network Sweep': 18.0,
    'HTTP Attack / Error Spike': 15.0,
    'DNS Query Burst': 12.0,
    'Bandwidth Spike': 10.0,
    'Behavioral Outlier': 0.0,
}

# Alert type codes for SecurityAlert persistence.
ALERT_TYPE_BY_CATEGORY: Dict[str, str] = {
    'DoS / SYN Flood': 'DOS_SYN_FLOOD_INDICATOR',
    'DoS / Traffic Flood': 'DOS_TRAFFIC_FLOOD_INDICATOR',
    'ICMP Flood': 'ICMP_FLOOD_INDICATOR',
    'Port Scan': 'PORT_SCAN_INDICATOR',
    'Network Sweep': 'NETWORK_SWEEP_INDICATOR',
    'HTTP Attack / Error Spike': 'HTTP_ATTACK_INDICATOR',
    'DNS Query Burst': 'DNS_BURST_INDICATOR',
    'Bandwidth Spike': 'BANDWIDTH_SPIKE_INDICATOR',
    'Behavioral Outlier': 'LIVE_ANOMALY_INDICATOR',
}


def _f(features: Dict[str, Any], key: str) -> float:
    try:
        return float(features.get(key) or 0.0)
    except (TypeError, ValueError):
        return 0.0


def classify_anomaly(
    features: Dict[str, Any],
    ensemble_percentile: float = 0.0,
    per_model_percentile: Optional[Dict[str, float]] = None,
    top_features: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """
    Analyze a 10-second network DeviceWindow feature dictionary and return:
      - anomaly_type: primary human-readable anomaly category
      - tags: list of concise understandable tags
      - is_attack_pattern: True if strong DoS/DDoS/scan/flood indicator matched
      - is_dos_pattern: True if DoS/DDoS/flood indicator matched
      - is_zero_activity: True when the window has no recorded flow traffic
      - attack_boost: additive priority boost (high weight for DoS/DDoS & attacks)
      - attack_signal: 0..100 raw strength of attack-pattern indicators
      - priority_score: 0..100 final weighted risk/priority score
      - severity: 'high' | 'medium' | 'low'
      - why: plain-English explanation of why this event was flagged
      - alert_type: SecurityAlert.alert_type value
    """
    feats = features or {}
    flows_ps = _f(feats, 'flows_per_sec')
    bytes_ps = _f(feats, 'bytes_per_sec')
    dst_ips = _f(feats, 'unique_dst_ips')
    dst_ports = _f(feats, 'unique_dst_ports')
    syn_cnt = _f(feats, 'syn_count')
    rst_ratio = _f(feats, 'failed_or_rst_ratio')
    dns_q = _f(feats, 'dns_queries')
    icmp_ratio = _f(feats, 'icmp_ratio')
    http_req = _f(feats, 'http_request_count')
    http_err = _f(feats, 'http_error_ratio')

    is_zero = flows_ps <= 0.0 and bytes_ps <= 0.0 and syn_cnt <= 0.0

    matched_types: List[str] = []
    tags: List[str] = []
    reasons: List[str] = []
    attack_signal = 0.0

    # Derived indicator: average bytes per flow (real SYN floods are tiny/header-only;
    # normal web/video bursts carry tens of KB per flow).
    bytes_per_flow = (bytes_ps / flows_ps) if flows_ps > 0 else 0.0

    # 1) DoS / SYN Flood (strict: requires massive SYN volume OR concentrated
    # tiny-payload half-open flood — prevents normal web browsing bursts from
    # being mislabeled as DoS/DDoS!)
    is_concentrated_syn = (
        syn_cnt >= 150
        and rst_ratio >= 0.60
        and dst_ips <= 5
        and bytes_per_flow < 1500.0
    )
    is_massive_syn = (
        syn_cnt >= 250
        and flows_ps >= 30.0
        and (rst_ratio >= 0.55 or bytes_per_flow < 600.0)
    )
    if is_concentrated_syn or is_massive_syn:
        matched_types.append('DoS / SYN Flood')
        tags.extend(['DoS/DDoS Pattern', 'SYN Flood'])
        if rst_ratio >= 0.5:
            tags.append('High Connection Reset')
        reasons.append(
            f"Concentrated/high-rate SYN flood pattern ({int(syn_cnt)} SYNs in 10s, "
            f"{flows_ps:.1f} flows/s, {rst_ratio * 100:.0f}% reset/incomplete, "
            f"{bytes_per_flow:.0f} B/flow)"
        )
        attack_signal = max(attack_signal, min(100.0, 72.0 + (syn_cnt / 25.0) + (rst_ratio * 18.0)))

    # 2) DoS / High-Rate Traffic Flood (require elevated resets OR tiny
    # header-only packets so healthy YouTube/video streaming with 90%+ success
    # and >1 KB/flow is NOT mislabeled as a DoS flood!)
    if (
        (flows_ps >= 100.0 and (rst_ratio >= 0.40 or bytes_per_flow < 400.0))
        or (flows_ps >= 60.0 and bytes_per_flow < 500.0 and rst_ratio >= 0.50)
    ):
        matched_types.append('DoS / Traffic Flood')
        if 'DoS/DDoS Pattern' not in tags:
            tags.append('DoS/DDoS Pattern')
        tags.append('Traffic Flood')
        reasons.append(
            f"Sustained high-rate flood ({flows_ps:.1f} flows/s, {rst_ratio * 100:.0f}% reset/incomplete, "
            f"{bytes_per_flow:.0f} B/flow)"
        )
        attack_signal = max(attack_signal, min(100.0, 68.0 + min(30.0, flows_ps * 0.25)))

    # 3) ICMP Flood (strict: >= 60% ICMP AND >= 20 flows/s)
    if icmp_ratio >= 0.6 and flows_ps >= 20.0:
        matched_types.append('ICMP Flood')
        if 'DoS/DDoS Pattern' not in tags:
            tags.append('DoS/DDoS Pattern')
        tags.append('ICMP Flood')
        reasons.append(
            f"ICMP traffic accounts for {icmp_ratio * 100:.0f}% of {flows_ps:.1f} flows/s"
        )
        attack_signal = max(attack_signal, min(100.0, 65.0 + icmp_ratio * 25.0))

    # 4) Port Scan (strict: >= 30 unique dst ports AND >= 30% failed/RST
    # so normal YouTube/QUIC ephemeral ports with 90%+ success are not flagged)
    if dst_ports >= 30 and rst_ratio >= 0.30:
        matched_types.append('Port Scan')
        tags.extend(['Reconnaissance', 'Port Scan'])
        reasons.append(
            f"Probed {int(dst_ports)} unique destination ports in 10s"
            + (f" ({rst_ratio * 100:.0f}% failed/reset)" if rst_ratio >= 0.2 else '')
        )
        attack_signal = max(attack_signal, min(95.0, 52.0 + min(40.0, dst_ports * 0.7)))

    # 5) Network Sweep (strict: >= 35 IPs with elevated resets, or >= 60 IPs)
    if (dst_ips >= 35 and rst_ratio >= 0.25) or dst_ips >= 60:
        matched_types.append('Network Sweep')
        if 'Reconnaissance' not in tags:
            tags.append('Reconnaissance')
        tags.append('Host Sweep')
        reasons.append(f"Contacted {int(dst_ips)} unique destination IPs in window")
        attack_signal = max(attack_signal, min(90.0, 48.0 + min(35.0, dst_ips * 0.6)))

    # 6) HTTP Attack / Error Spike
    if http_req >= 15 and http_err >= 0.5:
        matched_types.append('HTTP Attack / Error Spike')
        tags.extend(['Application Anomaly', 'HTTP Error Spike'])
        reasons.append(
            f"{int(http_req)} HTTP requests with {http_err * 100:.0f}% 4xx/5xx error rate"
        )
        attack_signal = max(attack_signal, min(88.0, 45.0 + http_err * 35.0))

    # 7) DNS Query Burst (strict: >= 60 queries in 10s)
    if dns_q >= 60:
        matched_types.append('DNS Query Burst')
        tags.append('DNS Burst')
        reasons.append(f"Unusually high DNS query volume ({int(dns_q)} queries in 10s)")
        attack_signal = max(attack_signal, min(80.0, 35.0 + min(35.0, dns_q * 0.3)))

    # 8) Bandwidth Spike (large throughput without flood signature)
    if bytes_ps >= 400_000.0 and 'DoS / Traffic Flood' not in matched_types:
        matched_types.append('Bandwidth Spike')
        tags.append('High Bandwidth')
        reasons.append(f"Large throughput burst ({bytes_ps / 1024:.1f} KB/s)")
        attack_signal = max(attack_signal, min(78.0, 32.0 + min(35.0, bytes_ps / 35_000.0)))

    # Pick highest-weight primary category
    if matched_types:
        matched_types.sort(key=lambda t: ATTACK_WEIGHTS.get(t, 0.0), reverse=True)
        primary_type = matched_types[0]
    else:
        primary_type = 'Behavioral Outlier'
        tags.append('Unusual Traffic')

    is_dos = any(t in ('DoS / SYN Flood', 'DoS / Traffic Flood', 'ICMP Flood') for t in matched_types)
    is_attack = len(matched_types) > 0
    attack_boost = ATTACK_WEIGHTS.get(primary_type, 0.0)

    # Detect harmless first-visit HTTPS / CDN website bursts so pure domain/DNS
    # novelty with healthy payloads and low resets does not flood alerts.
    dom_cnt = _f(feats, 'unique_domains')
    is_benign_web_burst = (
        not is_zero
        and not is_attack
        and rst_ratio < 0.25
        and syn_cnt < 60
        and dst_ports <= 10
        and icmp_ratio < 0.3
        and bytes_per_flow >= 1500.0
        and (dom_cnt >= 3 or dns_q >= 3 or dst_ips >= 4)
    )
    if is_benign_web_burst:
        tags.append('First-Visit Web Burst')

    # Extra informative tags from feature values
    if rst_ratio >= 0.65 and 'High Connection Reset' not in tags and not is_zero:
        tags.append('High Connection Reset')
    if flows_ps >= 10.0 and 'High Flow Rate' not in tags and not is_dos:
        tags.append('High Flow Rate')

    # Deduplicate tags preserving order
    seen = set()
    clean_tags = []
    for t in tags:
        if t not in seen:
            seen.add(t)
            clean_tags.append(t)

    # Count how many models agreed this window is anomalous (>= 90th pct)
    agreeing = 0
    total_models = 0
    if per_model_percentile:
        total_models = len(per_model_percentile)
        agreeing = sum(1 for v in per_model_percentile.values() if float(v) >= 90.0)
        if agreeing >= 4:
            clean_tags.append('Strong Model Consensus')

    # Weighted priority score (gives high weightage to DoS/DDoS and attacks)
    base_pct = max(0.0, min(100.0, float(ensemble_percentile)))
    if is_zero:
        priority = 0.0
    elif is_benign_web_burst:
        priority = min(38.0, round(base_pct * 0.35, 1))
    elif is_attack:
        priority = min(100.0, round(base_pct * 0.72 + attack_boost + (attack_signal * 0.12), 1))
    else:
        priority = min(84.0, round(base_pct * 0.78, 1))

    # 3-tier severity: high / medium / low
    if is_dos or priority >= 82.0:
        severity = 'high'
    elif is_attack or priority >= 58.0:
        severity = 'medium'
    else:
        severity = 'low'

    # Plain-English explanation
    if is_zero:
        why = (
            "No network flows or bytes were recorded in this window (idle/empty artifact). "
            "Should not be treated as an attack."
        )
    elif is_benign_web_burst:
        why = (
            f"Looks like a normal first-visit website/CDN burst ({int(dom_cnt)} domains, "
            f"{int(dns_q)} DNS queries, {bytes_per_flow:.0f} B/flow, low {rst_ratio * 100:.0f}% resets, "
            f"{int(dst_ports)} ports). Dampened to avoid false alarms."
        )
    elif reasons:
        model_note = (
            f" {agreeing}/{total_models} models flagged unusual deviation."
            if total_models > 0 else ''
        )
        why = '; '.join(reasons) + '.' + model_note + ' Indicator requiring human review.'
    else:
        feat_bits = []
        if isinstance(top_features, dict) and top_features:
            for k, v in list(top_features.items())[:3]:
                try:
                    feat_bits.append(f"{k.replace('_', ' ')} (z={float(v):.1f})")
                except (TypeError, ValueError):
                    feat_bits.append(str(k).replace('_', ' '))
        if feat_bits:
            why = (
                f"Statistical deviation from normal device baseline on: {', '.join(feat_bits)}. "
                "No known DoS/scan signature matched. Indicator requiring human review."
            )
        else:
            why = (
                f"Ensemble score {base_pct:.1f}% exceeded normal baseline threshold. "
                "No known attack signature matched. Indicator requiring human review."
            )

    return {
        'anomaly_type': primary_type,
        'all_types': matched_types or [primary_type],
        'tags': clean_tags,
        'is_attack_pattern': is_attack,
        'is_dos_pattern': is_dos,
        'is_zero_activity': is_zero,
        'is_benign_web_burst': is_benign_web_burst,
        'attack_boost': attack_boost,
        'attack_signal': round(attack_signal, 1),
        'priority_score': priority,
        'severity': severity,
        'why': why,
        'agreeing_models': agreeing,
        'total_models': total_models,
        'alert_type': ALERT_TYPE_BY_CATEGORY.get(primary_type, 'LIVE_ANOMALY_INDICATOR'),
    }

