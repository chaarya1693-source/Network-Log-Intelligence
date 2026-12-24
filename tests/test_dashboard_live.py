"""
tests/test_dashboard_live.py -- Phase 5 Dashboard live-summary endpoint & template tests.
"""
from datetime import datetime, timezone
import pytest
from django.test import Client

from database_app.models import (
    AIPrediction,
    Device,
    EvidenceFile,
    NetworkFlow,
    SecurityAlert,
)


@pytest.mark.django_db
def test_live_summary_endpoint_and_dashboard_polling_pages():
    dev = Device.objects.create(
        device_id='NET:aa:bb:cc:dd:ee:10',
        description='LabPhone',
        device_type='network_host',
        health_score=72.5,
    )
    evf = EvidenceFile.objects.create(
        original_filename='ring.pcap',
        file_path='/tmp/ring.pcap',
        vault_path='/tmp/vault_ring.pcap',
        working_path='/tmp/work_ring.pcap',
        evidence_type='pcap',
        file_size=128,
        sha256_hash='a' * 64,
        acquisition_timestamp=datetime(2026, 6, 1, 12, 0, 0, tzinfo=timezone.utc),
        collector_name='NetworkCollector',
    )
    flow = NetworkFlow.objects.create(
        device=dev,
        src_ip='192.168.137.25',
        dst_ip='93.184.216.34',
        src_port=51000,
        dst_port=443,
        protocol='TCP',
        flow_start=datetime(2026, 6, 1, 12, 0, 0, tzinfo=timezone.utc),
        flow_end=datetime(2026, 6, 1, 12, 0, 5, tzinfo=timezone.utc),
        duration_seconds=5.0,
        packets_fwd=10,
        bytes_fwd=1000,
    )
    AIPrediction.objects.create(
        model_name='AnomalyEnsemble',
        flow=flow,
        score=96.5,
        label='SUSPICIOUS',
        explanation={
            'device_id': dev.device_id,
            'per_model_percentile': {'IsolationForest': 97.0, 'Autoencoder': 96.0},
            'reason': 'High bytes_per_sec',
            'source_flow_ids': [flow.id],
            'source_event_ids': ['EVT-123456'],
        },
    )
    alert = SecurityAlert.objects.create(
        alert_type='LIVE_ANOMALY_INDICATOR',
        detector='AnomalyEnsemble',
        severity='high',
        reason='Anomalous burst',
        affected_asset=dev.device_id,
        metrics={
            'source_flow_ids': [flow.id],
            'features': {'flows_per_sec': 12.0, 'bytes_per_sec': 50000.0, 'unique_dst_ports': 20},
        },
        linked_event_ids=['EVT-123456'],
        linked_evidence_ids=[evf.evidence_id],
        status='UNDER_REVIEW',
    )

    client = Client()
    from django.contrib.auth import get_user_model
    client.force_login(get_user_model().objects.create_user(username='t_live1'))
    resp = client.get('/live-summary/')
    assert resp.status_code == 200
    data = resp.json()
    assert data['total_flows'] == 1
    assert data['total_predictions'] == 1
    assert data['open_alerts'] == 1
    assert data['devices'][0]['device_name'] == 'LabPhone'
    assert data['devices'][0]['health_score'] == 72.5
    assert data['recent_flows'][0]['duration_seconds'] == 5.0
    assert data['latest_scores'][0]['per_model_percentile']['IsolationForest'] == 97.0
    assert data['latest_scores'][0]['src_ip'] == '192.168.137.25'
    assert data['latest_scores'][0]['dst_ip'] == '93.184.216.34'
    assert data['latest_scores'][0]['result'] == 'Anomaly'
    assert data['latest_scores'][0]['severity'] == 'medium'
    assert data['alerts'][0]['alert_id'] == alert.alert_id
    assert evf.evidence_id in data['alerts'][0]['linked_evidence_ids']

    # Verify high (>=98) and low (<75) severities alongside medium
    AIPrediction.objects.create(model_name='AnomalyEnsemble', flow=flow, score=99.0, label='SUSPICIOUS')
    AIPrediction.objects.create(model_name='AnomalyEnsemble', flow=flow, score=35.0, label='NORMAL')
    sevs = {row['severity'] for row in client.get('/live-summary/').json()['latest_scores']}
    assert {'low', 'medium', 'high'}.issubset(sevs)

    for path in ('/', '/live-monitor/', '/network/', '/ai/'):
        page = client.get(path)
        assert page.status_code == 200
        assert '/live-summary/' in page.content.decode('utf-8')

    hud_html = client.get('/live-monitor/').content.decode('utf-8')
    assert 'LIVE NETWORK LOGS' in hud_html
    assert 'LIVE AI THREAT DETECTION' in hud_html

    ai_html = client.get('/ai/').content.decode('utf-8')
    assert 'LabPhone' in ai_html
    assert f'/evidence/{evf.evidence_id}/' in ai_html
    assert 'EVT-123456' in ai_html


@pytest.mark.django_db
def test_live_monitor_handles_empty_predictions_gracefully():
    """Network flows remain visible in /live-summary/ even when AIPrediction is empty."""
    NetworkFlow.objects.create(
        src_ip='192.168.137.30',
        dst_ip='8.8.8.8',
        src_port=55555,
        dst_port=53,
        protocol='UDP',
        flow_start=datetime(2026, 6, 1, 12, 5, 0, tzinfo=timezone.utc),
        flow_end=datetime(2026, 6, 1, 12, 5, 1, tzinfo=timezone.utc),
        duration_seconds=1.0,
        packets_fwd=2,
        bytes_fwd=120,
    )
    client = Client()
    from django.contrib.auth import get_user_model
    client.force_login(get_user_model().objects.create_user(username='t_live2'))
    resp = client.get('/live-summary/')
    assert resp.status_code == 200
    data = resp.json()
    assert data['total_flows'] == 1
    assert len(data['recent_flows']) == 1
    assert data['latest_scores'] == []
    assert client.get('/live-monitor/').status_code == 200


@pytest.mark.django_db
def test_live_summary_supports_large_limit_and_incremental_cursor():
    """/live-summary/ supports limit up to 1000 and after_flow_id/after_pred_id streaming."""
    flows = []
    for i in range(30):
        flows.append(NetworkFlow.objects.create(
            src_ip='192.168.137.40',
            dst_ip='1.1.1.1',
            src_port=40000 + i,
            dst_port=443,
            protocol='TCP',
            flow_start=datetime(2026, 6, 1, 12, 10, i % 60, tzinfo=timezone.utc),
            flow_end=datetime(2026, 6, 1, 12, 10, i % 60, tzinfo=timezone.utc),
            duration_seconds=0.5,
            packets_fwd=2,
            bytes_fwd=150,
        ))
    client = Client()
    from django.contrib.auth import get_user_model
    client.force_login(get_user_model().objects.create_user(username='t_live3'))
    all_30 = client.get('/live-summary/?limit=200').json()
    assert len(all_30['recent_flows']) == 30

    mid_id = flows[24].id
    inc = client.get(f'/live-summary/?after_flow_id={mid_id}&limit=200').json()
    assert len(inc['recent_flows']) == 5
    assert all(r['id'] > mid_id for r in inc['recent_flows'])

    rep_html = client.get('/reports/').content.decode('utf-8')
    assert 'eventsChart' in rep_html
    assert "fetch('/api/stats/')" not in rep_html


@pytest.mark.django_db
def test_api_stats_requires_auth_and_accepts_authenticated_session(settings):
    """/api/stats/ rejects unauthenticated requests when token is set, and allows logged-in users."""
    from django.contrib.auth.models import User

    settings.FORENSICS_API_TOKEN = 'secret-test-token'
    client = Client()
    assert client.get('/api/stats/').status_code == 401

    user = User.objects.create_user(username='analyst1', password='pw')
    client.force_login(user)
    resp = client.get('/api/stats/')
    assert resp.status_code == 200
    assert 'total_events' in resp.json()
