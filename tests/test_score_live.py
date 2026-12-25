"""
tests/test_score_live.py -- Live Scoring Worker, Correlation,
and Device Health Score tests.
"""
from datetime import datetime, timedelta, timezone
from django.core.management import call_command
import pytest

from database_app.management.commands.score_live import score_once
from database_app.models import (
    AIPrediction,
    Device,
    DeviceWindow,
    Event,
    NetworkFlow,
    RiskAssessment,
    SecurityAlert,
)
from ml.behavior import WINDOW_SCHEMA_VERSION
from ml.train_live import train_live


@pytest.mark.django_db
def test_score_live_handles_missing_models_gracefully(tmp_path):
    """If no trained model exists yet, score_once logs and leaves windows unscored."""
    dev = Device.objects.create(device_id='NET:11:22:33:44:55:66', device_type='network_host')
    now = datetime.now(timezone.utc)
    win = DeviceWindow.objects.create(
        device=dev,
        window_start=now - timedelta(seconds=20),
        window_end=now - timedelta(seconds=10),
        window_seconds=10,
        features={
            'flows_per_sec': 0.5, 'bytes_per_sec': 500.0, 'unique_dst_ips': 2.0,
            'unique_dst_ports': 2.0, 'syn_count': 1.0, 'failed_or_rst_ratio': 0.0,
            'dns_queries': 1.0, 'tcp_ratio': 0.8, 'udp_ratio': 0.2,
            'icmp_ratio': 0.0, 'usb_connected_count': 0.0,
            'unique_domains': 1.0, 'http_request_count': 1.0, 'http_error_ratio': 0.0,
        },
        source_flow_ids=['FLW-TEST0001'],
        is_scored=False,
    )

    summary = score_once(models_dir=tmp_path / 'empty_models')
    win.refresh_from_db()
    assert summary['windows_scored'] == 0
    assert dev.device_id in summary['missing_models_devices']
    assert win.is_scored is False
    assert AIPrediction.objects.count() == 0


@pytest.mark.django_db
def test_score_live_scores_correlates_updates_health_and_preserves_pcap(tmp_path):
    """score_once scores new windows, correlates USB/APK events, updates health, preserves pcap."""
    dev = Device.objects.create(device_id='NET:aa:bb:cc:dd:ee:01', device_type='network_host')
    t0 = datetime(2026, 6, 1, 10, 0, 0, tzinfo=timezone.utc)

    # 25 baseline normal windows for training
    for i in range(25):
        ws = t0 + timedelta(seconds=i * 10)
        DeviceWindow.objects.create(
            device=dev,
            window_start=ws,
            window_end=ws + timedelta(seconds=10),
            window_seconds=10,
            features={
                'flows_per_sec': 0.5, 'bytes_per_sec': 450.0 + i * 10,
                'unique_dst_ips': 2.0, 'unique_dst_ports': 2.0,
                'syn_count': 1.0, 'failed_or_rst_ratio': 0.0,
                'dns_queries': 1.0, 'tcp_ratio': 0.8, 'udp_ratio': 0.2,
                'icmp_ratio': 0.0, 'usb_connected_count': 0.0,
                'unique_domains': 1.0, 'http_request_count': 1.0, 'http_error_ratio': 0.0,
            },
            is_scored=True,
        )

    models_dir = tmp_path / 'saved_models'
    train_live(device_arg=dev.device_id, models_dir=models_dir, min_windows=10, persist_db=True)

    # Create a dummy ring pcap file & flow + correlated unseen USB + unknown-installer APK
    ring_pcap = tmp_path / 'ring_0001.pcap'
    ring_pcap.write_bytes(b'\xd4\xc3\xb2\xa1' + b'\x00' * 20)

    anom_end = t0 + timedelta(seconds=300)
    anom_start = anom_end - timedelta(seconds=10)

    flow = NetworkFlow.objects.create(
        device=dev,
        src_ip='192.168.137.10',
        dst_ip='93.184.216.34',
        src_port=51234,
        dst_port=443,
        protocol='TCP',
        flow_start=anom_start,
        flow_end=anom_end,
        duration_seconds=5.0,
        packets_fwd=100,
        bytes_fwd=500000,
        source_pcap=str(ring_pcap),
    )

    usb_dev = Device.objects.create(
        device_id='USB:VID_1234_PID_5678',
        device_type='usb_storage',
        first_seen=anom_end - timedelta(minutes=2),
    )
    usb_ev = Event.objects.create(
        event_timestamp=anom_end - timedelta(minutes=2),
        collector_name='USBCollector',
        event_type='usb_connected',
        device=usb_dev,
        source='test',
        metadata={'vendor_id': '1234', 'product_id': '5678'},
    )
    apk_ev = Event.objects.create(
        event_timestamp=anom_end - timedelta(minutes=1),
        collector_name='AndroidCollector',
        event_type='apk_installed',
        device=dev,
        source='test',
        metadata={'package': 'com.example.sideloaded', 'installer': 'unknown'},
    )

    anom_win = DeviceWindow.objects.create(
        device=dev,
        window_start=anom_start,
        window_end=anom_end,
        window_seconds=10,
        features={
            'flows_per_sec': 30.0, 'bytes_per_sec': 500000.0,
            'unique_dst_ips': 45.0, 'unique_dst_ports': 90.0,
            'syn_count': 60.0, 'failed_or_rst_ratio': 0.9,
            'dns_queries': 25.0, 'tcp_ratio': 1.0, 'udp_ratio': 0.0,
            'icmp_ratio': 0.0, 'usb_connected_count': 1.0,
            'unique_domains': 20.0, 'http_request_count': 15.0, 'http_error_ratio': 0.8,
        },
        source_flow_ids=[flow.id],
        source_event_ids=[],
        is_scored=False,
    )

    summary = score_once(models_dir=models_dir, correlation_window_minutes=5)
    assert summary['windows_scored'] >= 1
    assert summary['alerts_created'] >= 1

    anom_win.refresh_from_db()
    dev.refresh_from_db()
    assert anom_win.is_scored is True
    assert dev.health_score < 100.0

    pred = AIPrediction.objects.filter(flow=flow, label='SUSPICIOUS').first()
    assert pred is not None
    assert pred.feature_schema_version == WINDOW_SCHEMA_VERSION
    assert 'per_model_percentile' in pred.explanation
    assert flow.id in pred.explanation['source_flow_ids']

    alert = SecurityAlert.objects.filter(affected_asset=dev.device_id).first()
    assert alert is not None
    assert alert.status == 'UNDER_REVIEW'
    assert usb_ev.event_id not in alert.linked_event_ids
    assert len(alert.linked_evidence_ids) >= 1  # ring pcap preserved in vault

    # Non-network USB DeviceWindow must be ignored by score_once
    usb_win = DeviceWindow.objects.create(
        device=usb_dev,
        window_start=anom_start,
        window_end=anom_end,
        window_seconds=10,
        features=anom_win.features,
        source_flow_ids=[],
        source_event_ids=[usb_ev.event_id],
        is_scored=False,
    )
    score_once(models_dir=models_dir, correlation_window_minutes=5)
    usb_win.refresh_from_db()
    assert usb_win.is_scored is False
    assert not AIPrediction.objects.filter(event=usb_ev).exists()

    risk = RiskAssessment.objects.filter(asset=dev.device_id).first()
    assert risk is not None
    assert risk.level == 'high'
    assert len(risk.linked_evidence_ids) >= 1


@pytest.mark.django_db
def test_score_live_management_command_once(monkeypatch, tmp_path):
    """python manage.py score_live --once invokes score_once cleanly."""
    called = []
    monkeypatch.setattr(
        'database_app.management.commands.score_live.score_once',
        lambda: called.append(True) or {
            'windows_created': 0,
            'windows_scored': 0,
            'alerts_created': 0,
            'missing_models_devices': [],
        },
    )
    call_command('score_live', '--once')
    assert len(called) == 1


@pytest.mark.django_db
def test_score_live_handles_string_flow_ids_and_evd_ids_gracefully(tmp_path):
    """source_flow_ids with FLW-... or EVD-... strings must never raise ValueError on id__in."""
    dev = Device.objects.create(device_id='NET:aa:bb:cc:dd:ee:99', device_type='network_host')
    t0 = datetime(2026, 6, 1, 10, 0, 0, tzinfo=timezone.utc)
    for i in range(20):
        ws = t0 + timedelta(seconds=i * 10)
        DeviceWindow.objects.create(
            device=dev,
            window_start=ws,
            window_end=ws + timedelta(seconds=10),
            window_seconds=10,
            features={
                'flows_per_sec': 0.5, 'bytes_per_sec': 500.0 + i * 5,
                'unique_dst_ips': 2.0, 'unique_dst_ports': 2.0,
                'syn_count': 1.0, 'failed_or_rst_ratio': 0.0,
                'dns_queries': 1.0, 'tcp_ratio': 0.8, 'udp_ratio': 0.2,
                'icmp_ratio': 0.0, 'usb_connected_count': 0.0,
                'unique_domains': 1.0, 'http_request_count': 1.0, 'http_error_ratio': 0.0,
            },
            is_scored=True,
        )
    models_dir = tmp_path / 'saved_models'
    train_live(device_arg=dev.device_id, models_dir=models_dir, min_windows=10, persist_db=True)

    flow = NetworkFlow.objects.create(
        device=dev,
        src_ip='192.168.137.44',
        dst_ip='93.184.216.34',
        src_port=45000,
        dst_port=443,
        protocol='TCP',
        flow_start=t0 + timedelta(seconds=250),
        flow_end=t0 + timedelta(seconds=255),
        duration_seconds=5.0,
        packets_fwd=10,
        bytes_fwd=1000,
    )
    DeviceWindow.objects.create(
        device=dev,
        window_start=t0 + timedelta(seconds=250),
        window_end=t0 + timedelta(seconds=260),
        window_seconds=10,
        features={
            'flows_per_sec': 1.0, 'bytes_per_sec': 510.0,
            'unique_dst_ips': 2.0, 'unique_dst_ports': 2.0,
            'syn_count': 1.0, 'failed_or_rst_ratio': 0.0,
            'dns_queries': 1.0, 'tcp_ratio': 0.8, 'udp_ratio': 0.2,
            'icmp_ratio': 0.0, 'usb_connected_count': 0.0,
            'unique_domains': 1.0, 'http_request_count': 1.0, 'http_error_ratio': 0.0,
        },
        source_flow_ids=['EVD-22E7DB372990', flow.flow_id],
        source_event_ids=['EVT-DOESNOTEXIST'],
        is_scored=False,
    )

    summary = score_once(models_dir=models_dir)
    assert summary['windows_scored'] >= 1
    pred = AIPrediction.objects.filter(flow=flow).first()
    assert pred is not None
