"""
tests/test_vault_and_api.py -- Tests for Evidence Vault, CustodyEntry/HashRecord,
centralized ingest_event(), collector_manager, and API security hardening.
"""
import json
import os
import tempfile
from pathlib import Path
from unittest.mock import MagicMock
import pytest
from django.test import Client


@pytest.mark.django_db
def test_vault_acquire_verify_tamper_and_custody(tmp_path, monkeypatch):
    """Test vault acquire -> manifest -> verify OK -> tamper -> verify FAIL -> custody log."""
    from evidence import vault
    from database_app.models import CustodyEntry, EvidenceFile, HashRecord

    # Isolate vault directories under tmp_path
    monkeypatch.setattr(vault, "_project_root", lambda: tmp_path)

    src = tmp_path / "sample.bin"
    src.write_bytes(b"FORENSIC_EVIDENCE_PAYLOAD_001")

    ev = vault.acquire(
        source_path=src,
        collector_name="TestCollector",
        source_description="Unit test evidence",
        evidence_type="file",
        actor="tester",
    )
    assert ev.evidence_id.startswith("EVD-")
    assert Path(ev.vault_path).exists()
    assert Path(ev.working_path).exists()
    manifest_file = tmp_path / "evidence" / "manifests" / f"{ev.evidence_id}.json"
    assert manifest_file.exists()

    # Access log
    vault.log_access(ev, actor="analyzer", detail="Read for unit test")

    # Verify untampered
    res_ok = vault.verify(ev, actor="verifier")
    assert res_ok["verified"] is True
    ev.refresh_from_db()
    assert ev.is_verified is True

    # Duplicate acquire reuses EvidenceFile and appends CustodyEntry
    src2 = tmp_path / "sample_copy.bin"
    src2.write_bytes(b"FORENSIC_EVIDENCE_PAYLOAD_001")
    ev_dup = vault.acquire(src2, "TestCollector", "Duplicate", actor="tester")
    assert ev_dup.pk == ev.pk

    # Tamper with working copy
    Path(ev.working_path).write_bytes(b"TAMPERED_WORKING_COPY")
    res_bad = vault.verify(ev, actor="verifier")
    assert res_bad["verified"] is False
    ev.refresh_from_db()
    assert ev.is_verified is False

    # Custody history is append-only (acquired, accessed, verified, acquired, verified)
    assert CustodyEntry.objects.filter(evidence=ev).count() == 5
    assert HashRecord.objects.filter(evidence=ev, result="mismatch").exists()


@pytest.mark.django_db
def test_ingest_event_burst_dedup():
    """Test ingest_event suppresses burst duplicates within window."""
    from datetime import datetime, timezone
    from forensics_core.ingest import ingest_event

    raw = {
        "event_timestamp": datetime.now(timezone.utc),
        "event_type": "usb_connected",
        "source": "Kernel-PnP",
        "description": "Test device",
        "source_record_id": "burst-test-1",
        "collector_name": "USBCollector",
        "metadata": {},
    }
    ev1, created1 = ingest_event(raw)
    ev2, created2 = ingest_event(raw)
    assert created1 is True
    assert created2 is False
    assert ev1.pk == ev2.pk


@pytest.mark.django_db
def test_api_auth_and_collector_manager(settings):
    """Test API token auth (Bearer + X-API-Token) and collector_manager start/stop."""
    from collectors.collector_manager import get_registry, register, unregister

    settings.DEBUG = False
    settings.FORENSICS_API_TOKEN = "super-secret-token"

    fake_col = MagicMock()
    fake_col.name = "FakeCollector"
    fake_col.is_running = False
    fake_col.get_status.return_value = {"name": "FakeCollector", "is_running": False}
    register(fake_col)

    client = Client()
    try:
        # Unauthenticated POST rejected
        r_unauth = client.post(
            "/api/collectors/start/",
            data=json.dumps({"name": "FakeCollector"}),
            content_type="application/json",
        )
        assert r_unauth.status_code == 401

        # Authenticated with X-API-Token
        r_start = client.post(
            "/api/collectors/start/",
            data=json.dumps({"name": "FakeCollector"}),
            content_type="application/json",
            HTTP_X_API_TOKEN="super-secret-token",
        )
        assert r_start.status_code == 200
        fake_col.start.assert_called_once()

        # Unknown collector -> 404
        r_404 = client.post(
            "/api/collectors/stop/",
            data=json.dumps({"name": "NoSuchCollector"}),
            content_type="application/json",
            HTTP_AUTHORIZATION="Bearer super-secret-token",
        )
        assert r_404.status_code == 404
    finally:
        unregister("FakeCollector")


@pytest.mark.django_db
def test_api_network_import_path_restriction(settings, tmp_path):
    """Test /api/network/import/ rejects paths outside FORENSICS_IMPORT_DIR."""
    settings.DEBUG = False
    settings.FORENSICS_API_TOKEN = "tok"
    settings.FORENSICS_IMPORT_DIR = str(tmp_path)

    client = Client()
    # Path traversal / outside directory
    r_bad = client.post(
        "/api/network/import/",
        data=json.dumps({"filepath": str(Path(settings.BASE_DIR) / "forensics.db")}),
        content_type="application/json",
        HTTP_AUTHORIZATION="Bearer tok",
    )
    assert r_bad.status_code == 400

    # Non-existent file inside import dir -> 404
    r_missing = client.post(
        "/api/network/import/",
        data=json.dumps({"filepath": str(tmp_path / "missing.pcap")}),
        content_type="application/json",
        HTTP_AUTHORIZATION="Bearer tok",
    )
    assert r_missing.status_code == 404

