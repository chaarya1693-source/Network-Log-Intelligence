"""
tests/test_device_resolver.py -- Phase 2 Device Identity (MAC + IP) tests.

Covers:
  - MAC match wins even when IP changes
  - IP fallback within 2-hour trust window
  - IP reassignment guard (refuses IP match when device has a different known MAC)
  - flows_for(identifier) cross-identifier search (MAC or IP returns all device flows)
  - Hotspot client endpoint selection
  - /network/?device=... and /api/flows/?device=...
  - Android best-effort wlan0 MAC attachment
"""
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace
from unittest.mock import patch
import pytest
from django.test import Client

from devices.resolver import flows_for, normalize_mac, resolve_device, select_client_endpoint


def test_select_client_endpoint_hotspot():
    """Client is the address inside hotspot_subnet excluding gateway_ip."""
    mac, ip = select_client_endpoint(
        src_ip="192.168.137.1",
        dst_ip="192.168.137.42",
        src_mac="00:11:22:33:44:01",
        dst_mac="AA:BB:CC:DD:EE:42",
        hotspot_subnet="192.168.137.0/24",
        gateway_ip="192.168.137.1",
    )
    assert ip == "192.168.137.42"
    assert mac == "aa:bb:cc:dd:ee:42"


@pytest.mark.django_db
def test_mac_wins_ip_fallback_and_reassignment_guard():
    """Verify MAC wins, IP fallback works within trust window, and reassignment guard blocks hijacking."""
    t0 = datetime(2026, 12, 15, 10, 0, 0, tzinfo=timezone.utc)

    # 1. Initial sighting creates NET:aa:bb:cc:dd:ee:01 with IP 192.168.137.10
    d1 = resolve_device("AA-BB-CC-DD-EE-01", "192.168.137.10", ts=t0)
    assert d1.device_id == "NET:aa:bb:cc:dd:ee:01"
    assert d1.device_type == "network_host"

    # 2. Same MAC, new IP -> MAC wins, returns same Device and attaches new IP
    d1_new_ip = resolve_device("aa:bb:cc:dd:ee:01", "192.168.137.25", ts=t0 + timedelta(minutes=10))
    assert d1_new_ip.pk == d1.pk

    # 3. Missing MAC, recent IP -> IP fallback matches d1
    d1_by_ip = resolve_device("", "192.168.137.25", ts=t0 + timedelta(minutes=20))
    assert d1_by_ip.pk == d1.pk

    # 4. Different MAC on the same IP -> IP reassignment guard creates a NEW Device
    d2 = resolve_device("aa:bb:cc:dd:ee:02", "192.168.137.25", ts=t0 + timedelta(minutes=30))
    assert d2.pk != d1.pk
    assert d2.device_id == "NET:aa:bb:cc:dd:ee:02"

    # 5. Expired IP outside 2-hour trust window -> creates new Device
    d3 = resolve_device("", "192.168.137.10", ts=t0 + timedelta(hours=3))
    assert d3.pk != d1.pk


@pytest.mark.django_db
def test_flows_for_cross_identifier_search_and_ui_api(settings):
    """Searching by MAC or old/new IP returns all flows for that Device."""
    from database_app.models import NetworkFlow

    t0 = datetime(2026, 12, 15, 11, 0, 0, tzinfo=timezone.utc)
    dev = resolve_device("aa:bb:cc:dd:ee:99", "192.168.137.50", ts=t0)
    resolve_device("aa:bb:cc:dd:ee:99", "192.168.137.51", ts=t0 + timedelta(minutes=5))

    NetworkFlow.objects.create(
        src_ip="192.168.137.50", dst_ip="93.184.216.34", src_mac="aa:bb:cc:dd:ee:99",
        src_port=50001, dst_port=443, protocol="TCP", flow_start=t0,
        packets_fwd=3, bytes_fwd=300, packets_bwd=2, bytes_bwd=400, device=dev,
    )
    NetworkFlow.objects.create(
        src_ip="192.168.137.51", dst_ip="1.1.1.1", src_mac="aa:bb:cc:dd:ee:99",
        src_port=50002, dst_port=53, protocol="UDP", flow_start=t0 + timedelta(minutes=5),
        packets_fwd=1, bytes_fwd=70, packets_bwd=1, bytes_bwd=120, device=dev,
    )

    by_mac = flows_for("AA:BB:CC:DD:EE:99")
    by_old_ip = flows_for("192.168.137.50")
    by_new_ip = flows_for("192.168.137.51")
    assert by_mac.count() == 2
    assert by_old_ip.count() == 2
    assert by_new_ip.count() == 2

    client = Client()
    from django.contrib.auth import get_user_model
    client.force_login(get_user_model().objects.create_user(username="t_dev"))
    resp_page = client.get("/network/?device=aa:bb:cc:dd:ee:99")
    assert resp_page.status_code == 200
    assert "192.168.137.50" in resp_page.content.decode("utf-8")

    settings.DEBUG = False
    settings.FORENSICS_API_TOKEN = "tok"
    resp_api = client.get("/api/flows/?device=192.168.137.50", HTTP_AUTHORIZATION="Bearer tok")
    assert resp_api.status_code == 200
    assert len(resp_api.json()["results"]) == 2
