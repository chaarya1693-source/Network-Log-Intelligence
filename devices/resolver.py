"""
devices/resolver.py -- Device identity resolution across MAC, IP, and serials.

Rules for resolve_device(mac, ip, ts):
  1. MAC match wins (normalized lowercase colon-separated).
  2. Otherwise match a recently seen IP within `trust_window_hours` (default 2 h).
  3. IP reassignment guard: refuse the IP match if `mac` is provided and the
     IP's existing Device already has a different known MAC.
  4. Otherwise create a new Device(device_type='network_host', device_id='NET:<mac or ip>').
  5. Update `last_seen` on matched/created DeviceIdentifier rows.
"""
from __future__ import annotations

import ipaddress
import re
from datetime import datetime, timedelta, timezone
from typing import Optional, Tuple

from django.db.models import Q

_RE_MAC = re.compile(r'^[0-9a-f]{2}(:[0-9a-f]{2}){5}$')


def normalize_mac(mac: Optional[str]) -> str:
    """Normalize MAC address to lowercase colon-separated form, or '' if invalid."""
    if not mac:
        return ''
    cleaned = mac.strip().lower().replace('-', ':')
    if _RE_MAC.match(cleaned):
        return cleaned
    return ''


def _upsert_identifier(device, kind: str, value: str, ts: datetime) -> None:
    from database_app.models import DeviceIdentifier

    if not value:
        return
    obj, created = DeviceIdentifier.objects.get_or_create(
        device=device,
        kind=kind,
        value=value,
        defaults={'last_seen': ts},
    )
    if not created and obj.last_seen < ts:
        obj.last_seen = ts
        obj.save(update_fields=['last_seen'])


def select_client_endpoint(
    src_ip: str,
    dst_ip: str,
    src_mac: str = '',
    dst_mac: str = '',
    hotspot_subnet: str = '192.168.137.0/24',
    gateway_ip: str = '192.168.137.1',
) -> Tuple[str, str]:
    """
    Identify the client side of a flow: the address inside `hotspot_subnet`
    excluding `gateway_ip`. Falls back to (src_mac, src_ip) if neither is in subnet.
    Returns (client_mac, client_ip).
    """
    try:
        net = ipaddress.ip_network(hotspot_subnet, strict=False)
    except ValueError:
        net = None

    def _in_client_subnet(ip_str: str) -> bool:
        if not ip_str or ip_str == gateway_ip or net is None:
            return False
        try:
            return ipaddress.ip_address(ip_str) in net
        except ValueError:
            return False

    if _in_client_subnet(src_ip):
        return normalize_mac(src_mac), src_ip
    if _in_client_subnet(dst_ip):
        return normalize_mac(dst_mac), dst_ip
    return normalize_mac(src_mac), (src_ip or dst_ip or '')


def resolve_device(
    mac: Optional[str],
    ip: Optional[str],
    ts: Optional[datetime] = None,
    trust_window_hours: float = 2.0,
):
    """
    Resolve (mac, ip) at timestamp `ts` to a Device row, creating one if needed.
    Returns None only if both `mac` and `ip` are empty/invalid.
    """
    from database_app.models import Device, DeviceIdentifier

    norm_mac = normalize_mac(mac)
    clean_ip = (ip or '').strip()
    if not norm_mac and not clean_ip:
        return None

    ref_ts = ts or datetime.now(timezone.utc)
    if ref_ts.tzinfo is None:
        ref_ts = ref_ts.replace(tzinfo=timezone.utc)

    device = None

    # 1. MAC match wins
    if norm_mac:
        ident = (
            DeviceIdentifier.objects.select_related('device')
            .filter(kind='mac', value=norm_mac)
            .order_by('-last_seen')
            .first()
        )
        if ident:
            device = ident.device

    # 2. Recent IP fallback (with IP reassignment guard)
    if device is None and clean_ip:
        cutoff = ref_ts - timedelta(hours=trust_window_hours)
        ip_idents = (
            DeviceIdentifier.objects.select_related('device')
            .filter(kind='ip', value=clean_ip, last_seen__gte=cutoff)
            .order_by('-last_seen')
        )
        for cand in ip_idents:
            if norm_mac:
                # Refuse if that device already has a different known MAC (IP reassigned)
                has_other_mac = (
                    DeviceIdentifier.objects.filter(device=cand.device, kind='mac')
                    .exclude(value=norm_mac)
                    .exists()
                )
                if has_other_mac:
                    continue
            device = cand.device
            break

    # 3. Create new network_host Device
    if device is None:
        dev_id = f"NET:{norm_mac or clean_ip}"
        device, _ = Device.objects.get_or_create(
            device_id=dev_id,
            defaults={
                'device_type': 'network_host',
                'description': f"Network host {norm_mac or clean_ip}",
            },
        )

    # 4. Update identifiers and device.last_seen
    if norm_mac:
        _upsert_identifier(device, 'mac', norm_mac, ref_ts)
    if clean_ip:
        _upsert_identifier(device, 'ip', clean_ip, ref_ts)
    Device.objects.filter(pk=device.pk).update(last_seen=ref_ts)
    return device


def flows_for(identifier: str):
    """
    Return a NetworkFlow QuerySet for a device identified by MAC or IP,
    including flows logged under its other identifiers.
    """
    from database_app.models import DeviceIdentifier, NetworkFlow

    raw = (identifier or '').strip()
    if not raw:
        return NetworkFlow.objects.none()

    norm_mac = normalize_mac(raw)
    ident_qs = DeviceIdentifier.objects.filter(
        Q(kind='mac', value=norm_mac) if norm_mac else Q(kind='ip', value=raw)
    )
    device_ids = list(ident_qs.values_list('device_id', flat=True).distinct())

    if device_ids:
        all_macs = list(
            DeviceIdentifier.objects.filter(device_id__in=device_ids, kind='mac')
            .values_list('value', flat=True)
        )
        all_ips = list(
            DeviceIdentifier.objects.filter(device_id__in=device_ids, kind='ip')
            .values_list('value', flat=True)
        )
        q = Q(device_id__in=device_ids)
        if all_ips:
            q |= Q(src_ip__in=all_ips) | Q(dst_ip__in=all_ips)
        if all_macs:
            q |= Q(src_mac__in=all_macs) | Q(dst_mac__in=all_macs)
        return NetworkFlow.objects.filter(q).distinct().order_by('-flow_start')

    if norm_mac:
        return NetworkFlow.objects.filter(Q(src_mac=norm_mac) | Q(dst_mac=norm_mac)).order_by('-flow_start')
    return NetworkFlow.objects.filter(Q(src_ip=raw) | Q(dst_ip=raw)).order_by('-flow_start')
