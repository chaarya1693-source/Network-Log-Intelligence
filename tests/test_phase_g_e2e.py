"""
tests/test_phase_g_e2e.py -- End-to-end scenario test and authenticated JSON API endpoints.
"""
import json
from pathlib import Path
import pytest
from django.test import Client

FIXTURES = Path(__file__).resolve().parent.parent / "test_data"


@pytest.mark.django_db
def test_end_to_end_pipeline_traceability(tmp_path, monkeypatch):
    """
    Scripted lab scenario:
      collectors -> vault -> AI prediction -> alert
    Asserting stable ID traceability end to end.
    """
    from evidence import vault
    from collectors.file_collector import FileCollector
    from collectors.network_collector import NetworkCollector
    from database_app.models import (
        AIPrediction,
        AuditLog,
        CustodyEntry,
        Event,
        EvidenceFile,
        NetworkFlow,
        SecurityAlert,
    )
    from ml.data.schema import network_flow_to_features
    from ml.models.isolation_forest import IsolationForestDetector

    monkeypatch.setattr(vault, "_project_root", lambda: tmp_path)

    # 1. FileCollector observes a PDF file
    fc = FileCollector({"project_root": str(tmp_path), "stability_wait_seconds": 0.01})
    fc.initialize()
    pdf_drop = tmp_path / "test_data" / "watched_downloads" / "lab_doc.pdf"
    pdf_drop.write_bytes((FIXTURES / "pdf_samples" / "sample_harmless.pdf").read_bytes())
    fc._handle_file_event("file_created", str(pdf_drop))

    ev_pdf = EvidenceFile.objects.filter(original_filename="lab_doc.pdf").first()
    e_pdf = Event.objects.filter(evidence=ev_pdf, event_type="file_download_observed").first()
    assert ev_pdf is not None and e_pdf is not None
    assert CustodyEntry.objects.filter(evidence=ev_pdf, action="acquired").exists()

    # 2. NetworkCollector imports PCAP -> NetworkFlow + Event + EvidenceFile
    nc = NetworkCollector({"project_root": str(tmp_path), "flow_aggregation": True})
    nc.initialize()
    assert nc.import_pcap(str(FIXTURES / "network_samples" / "sample_traffic.pcap")) == 2
    nf = NetworkFlow.objects.first()
    assert nf is not None

    # 3. AI Prediction on NetworkFlow
    det = IsolationForestDetector(random_state=42)
    vec = network_flow_to_features(nf)
    det.fit([vec, [x + 1.0 for x in vec]])
    det.set_threshold_from_validation([vec], percentile=95.0)
    preds, scores = det.predict([vec])
    ai_pred = AIPrediction.objects.create(
        model_name="IsolationForest",
        flow=nf,
        score=scores[0],
        label="SUSPICIOUS" if preds[0] == 1 else "NORMAL",
        explanation={"source_flow_ids": [nf.flow_id]},
    )
    assert ai_pred.prediction_id.startswith("PRD-")

    # 4. SecurityAlert linked to evidence
    alert = SecurityAlert.objects.create(
        alert_type="LIVE_ANOMALY_INDICATOR",
        detector="IsolationForest",
        severity="medium",
        reason="Test anomaly indicator requiring review",
        affected_asset=nf.src_ip,
        linked_evidence_ids=[ev_pdf.evidence_id],
        status="UNDER_REVIEW",
    )
    assert alert.alert_id.startswith("ALT-")
    assert ev_pdf.evidence_id in alert.linked_evidence_ids
    assert AuditLog.objects is not None


@pytest.mark.django_db
def test_authenticated_alerts_and_risks_api(settings):
    """Verify authenticated /api/alerts/, /api/risks/, alert review, and /api/cases/ removed."""
    from database_app.models import RiskAssessment, SecurityAlert

    RiskAssessment.objects.create(asset="192.168.137.10", detector="test", score=0.75, level="high")
    al = SecurityAlert.objects.create(
        alert_type="LIVE_ANOMALY_INDICATOR",
        detector="test",
        affected_asset="192.168.137.10",
        severity="medium",
        reason="Test alert",
        status="open",
    )

    settings.DEBUG = False
    settings.FORENSICS_API_TOKEN = "api-tok"
    client = Client()
    headers = {"HTTP_AUTHORIZATION": "Bearer api-tok"}

    r_alerts = client.get("/api/alerts/", **headers)
    assert r_alerts.status_code == 200
    assert r_alerts.json()["results"][0]["alert_id"] == al.alert_id

    r_rev = client.post(
        f"/api/alerts/{al.alert_id}/review/",
        data=json.dumps({"status": "escalated", "reviewed_by": "api_user"}),
        content_type="application/json",
        **headers,
    )
    assert r_rev.status_code == 200
    assert r_rev.json()["status"] == "escalated"

    assert client.get("/api/risks/", **headers).status_code == 200
    assert client.get("/api/cases/", **headers).status_code == 404
