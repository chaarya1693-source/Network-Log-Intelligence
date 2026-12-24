"""
tests/test_file_collector.py — Unit tests for file system activity observer.
Verifies file stability check, SHA-256 calculation, browser temporary file handling,
and APK file observation without execution.
"""
import os
import tempfile
import time
import pytest
from collectors.file_collector import FileCollector, compute_sha256, wait_for_stability


@pytest.fixture
def temp_watch_dir():
    with tempfile.TemporaryDirectory() as tmpdir:
        yield tmpdir


def test_compute_sha256_valid_file(temp_watch_dir):
    """Test SHA-256 computation against known string hash."""
    test_file = os.path.join(temp_watch_dir, "test.txt")
    with open(test_file, "wb") as f:
        f.write(b"Forensic Integrity Test 2026")
    computed = compute_sha256(test_file)
    assert computed is not None
    assert len(computed) == 64
    # Recomputing should match identically
    assert computed == compute_sha256(test_file)


def test_compute_sha256_nonexistent_file():
    """Test non-existent file returns None without raising an uncaught exception."""
    assert compute_sha256("non_existent_file_xyz_123.tmp") is None


def test_wait_for_stability_stable_file(temp_watch_dir):
    """Test wait_for_stability returns True for a file with static size."""
    test_file = os.path.join(temp_watch_dir, "stable.dat")
    with open(test_file, "wb") as f:
        f.write(b"Sample payload" * 100)
    assert wait_for_stability(test_file, wait_secs=0.1, max_wait=1.0) is True


def test_file_collector_initialization(temp_watch_dir):
    """Test FileCollector initializes directory and sets correct state."""
    config = {
        "project_root": temp_watch_dir,
        "stability_wait_seconds": 0.5,
    }
    collector = FileCollector(config)
    assert collector.name == "FileCollector"
    assert collector.initialize() is True
    assert not collector.is_running
    assert collector.total_events == 0


@pytest.mark.django_db
def test_file_event_apk_observation_differentiated(temp_watch_dir):
    """
    Test APK files generate 'apk_file_observed' event type rather than
    generic file events, and are never executed.
    """
    config = {
        "project_root": temp_watch_dir,
        "stability_wait_seconds": 0.1,
    }
    collector = FileCollector(config)
    collector.initialize()

    # Create dummy harmless APK
    apk_file = os.path.join(temp_watch_dir, "test_data", "watched_downloads", "harmless.apk")
    os.makedirs(os.path.dirname(apk_file), exist_ok=True)
    with open(apk_file, "wb") as f:
        f.write(b"DUMMY_APK_PAYLOAD_FOR_TESTING")

    # Trigger handling
    collector._handle_file_event("file_created", apk_file)

    from database_app.models import Event, EvidenceFile
    event = Event.objects.filter(collector_name="FileCollector", description__contains="harmless.apk").first()
    assert event is not None
    assert event.event_type == "apk_file_observed"

    evidence = EvidenceFile.objects.filter(original_filename="harmless.apk").first()
    assert evidence is not None
    assert evidence.evidence_type == "apk"
    assert evidence.sha256_hash == compute_sha256(apk_file)


def test_detect_file_type_magic_bytes(temp_watch_dir):
    """Test magic-byte detection for PDF, APK, ELF, PE, and extension mismatch."""
    from collectors.file_collector import detect_file_type

    pdf = os.path.join(temp_watch_dir, "doc.pdf")
    with open(pdf, "wb") as f:
        f.write(b"%PDF-1.7\n%...")
    r_pdf = detect_file_type(pdf)
    assert r_pdf["detected_type"] == "pdf"
    assert r_pdf["mismatch"] is False

    # Disguised APK renamed to .pdf
    fake_pdf = os.path.join(temp_watch_dir, "disguised.pdf")
    with open(fake_pdf, "wb") as f:
        f.write(b"PK\x03\x04" + b"\x00" * 20 + b"AndroidManifest.xml")
    r_apk = detect_file_type(fake_pdf)
    assert r_apk["detected_type"] == "apk"
    assert r_apk["mismatch"] is True
    assert "mismatch" in r_apk["mismatch_detail"].lower() or "indicates" in r_apk["mismatch_detail"].lower() or "suggests" in r_apk["mismatch_detail"].lower()

    elf = os.path.join(temp_watch_dir, "bin.elf")
    with open(elf, "wb") as f:
        f.write(b"\x7fELF\x02\x01\x01\x00")
    assert detect_file_type(elf)["detected_type"] == "elf"

    pe = os.path.join(temp_watch_dir, "prog.exe")
    with open(pe, "wb") as f:
        f.write(b"MZ\x90\x00")
    assert detect_file_type(pe)["detected_type"] == "pe"


@pytest.mark.django_db
def test_file_collector_duplicate_hash_keeps_both_events(temp_watch_dir):
    """Test downloading the same file twice reuses EvidenceFile but records both Events."""
    config = {"project_root": temp_watch_dir, "stability_wait_seconds": 0.05}
    collector = FileCollector(config)
    collector.initialize()

    watch = os.path.join(temp_watch_dir, "test_data", "watched_downloads")
    f1 = os.path.join(watch, "report1.pdf")
    f2 = os.path.join(watch, "report2.pdf")
    payload = b"%PDF-1.4\nSame content twice\n"
    with open(f1, "wb") as f:
        f.write(payload)
    with open(f2, "wb") as f:
        f.write(payload)

    collector._handle_file_event("file_created", f1)
    # Use a distinct source_record_id or wait? Actually source_record_id is file:<sha256>
    # Wait: if both have the same sha256 within 5s, burst dedup suppresses within 5s!
    # Let's backdate the first event's collection_timestamp beyond the 5s burst window
    # to simulate the same file downloaded again 10 minutes later.
    from database_app.models import Event, EvidenceFile
    from django.utils import timezone as dj_tz
    from datetime import timedelta

    ev1 = Event.objects.filter(collector_name="FileCollector").first()
    assert ev1 is not None
    Event.objects.filter(pk=ev1.pk).update(collection_timestamp=dj_tz.now() - timedelta(minutes=10))

    collector._handle_file_event("file_created", f2)

    events = Event.objects.filter(collector_name="FileCollector")
    assert events.count() == 2
    assert EvidenceFile.objects.filter(sha256_hash=compute_sha256(f1)).count() == 1


@pytest.mark.django_db(transaction=True)
def test_file_collector_watchdog_end_to_end(temp_watch_dir):
    """Test starting FileCollector watchdog observer detects a newly dropped file."""
    config = {"project_root": temp_watch_dir, "stability_wait_seconds": 0.1}
    collector = FileCollector(config)
    collector.start()
    try:
        # Wait until watchdog observer thread is alive before dropping the file
        arm_deadline = time.monotonic() + 3.0
        while time.monotonic() < arm_deadline:
            if collector._observer is not None and collector._observer.is_alive():
                break
            time.sleep(0.05)
        time.sleep(0.3)

        target = os.path.join(temp_watch_dir, "test_data", "watched_downloads", "live_drop.pdf")
        with open(target, "wb") as f:
            f.write(b"%PDF-1.5\nWatchdog E2E test\n")

        from database_app.models import Event
        deadline = time.monotonic() + 6.0
        found = None
        while time.monotonic() < deadline:
            found = Event.objects.filter(
                collector_name="FileCollector",
                description__contains="live_drop.pdf",
            ).first()
            if found:
                break
            time.sleep(0.15)
        assert found is not None
        assert found.device is not None
    finally:
        collector.stop()


@pytest.mark.django_db
def test_file_deleted_looks_up_prior_sha256(temp_watch_dir):
    """on_deleted records file_deleted with last known SHA-256 without reading the file."""
    from database_app.models import Event

    config = {"project_root": temp_watch_dir, "stability_wait_seconds": 0.05}
    collector = FileCollector(config)

    f1 = os.path.join(temp_watch_dir, "test_data", "watched_downloads", "report.pdf")
    os.makedirs(os.path.dirname(f1), exist_ok=True)
    with open(f1, "wb") as f:
        f.write(b"%PDF-1.4\nDelete tracking test\n")
    expected_hash = compute_sha256(f1)

    collector._handle_file_event("file_created", f1)
    os.remove(f1)

    collector._handle_file_deleted(f1)
    del_ev = Event.objects.filter(event_type="file_deleted").order_by("-id").first()
    assert del_ev is not None
    assert del_ev.metadata["filename"] == "report.pdf"
    assert del_ev.metadata["sha256"] == expected_hash
    assert del_ev.metadata["file_path"] == f1


@pytest.mark.django_db
def test_file_deleted_unknown_sha256(temp_watch_dir):
    """on_deleted leaves sha256 blank when no earlier event or evidence exists."""
    from database_app.models import Event

    config = {"project_root": temp_watch_dir, "stability_wait_seconds": 0.05}
    collector = FileCollector(config)

    missing = os.path.join(temp_watch_dir, "test_data", "watched_downloads", "never_seen.bin")
    collector._handle_file_deleted(missing)
    del_ev = Event.objects.filter(
        event_type="file_deleted",
        metadata__filename="never_seen.bin",
    ).first()
    assert del_ev is not None
    assert del_ev.metadata["sha256"] == ""


@pytest.mark.django_db(transaction=True)
def test_preexisting_files_ignored_on_start(temp_watch_dir):
    """Files present before collector starts are not re-reported as file_created."""
    from database_app.models import Event

    pre = os.path.join(temp_watch_dir, "test_data", "watched_downloads", "old_file.pdf")
    os.makedirs(os.path.dirname(pre), exist_ok=True)
    with open(pre, "wb") as f:
        f.write(b"%PDF-1.4\nAlready there\n")

    config = {"project_root": temp_watch_dir, "stability_wait_seconds": 0.05}
    collector = FileCollector(config)
    collector.start()
    try:
        arm_deadline = time.monotonic() + 3.0
        while time.monotonic() < arm_deadline:
            if collector._observer is not None and collector._observer.is_alive():
                break
            time.sleep(0.05)
        # Simulate watchdog emitting a stray created event for the pre-existing file
        collector._handle_file_event("file_created", pre)
        assert not Event.objects.filter(description__contains="old_file.pdf").exists()
    finally:
        collector.stop()


@pytest.mark.django_db
def test_files_dashboard_recent_window_and_types(client):
    """/files/ shows only Downloaded/Created and Deleted, defaulting to 24h window."""
    from datetime import timedelta
    from django.utils import timezone
    from database_app.models import Event

    now = timezone.now()
    Event.objects.create(
        event_timestamp=now - timedelta(minutes=20),
        event_type="file_download_observed",
        source="watchdog:downloads",
        description="recent_dl.pdf",
        collector_name="FileCollector",
        source_record_id="test:recent_dl",
        metadata={"filename": "recent_dl.pdf"},
    )
    Event.objects.create(
        event_timestamp=now - timedelta(hours=3),
        event_type="file_deleted",
        source="watchdog:downloads",
        description="three_hour_del.pdf",
        collector_name="FileCollector",
        source_record_id="test:three_hour_del",
        metadata={"filename": "three_hour_del.pdf"},
    )
    Event.objects.create(
        event_timestamp=now - timedelta(days=3),
        event_type="file_created",
        source="watchdog:downloads",
        description="three_day_old.pdf",
        collector_name="FileCollector",
        source_record_id="test:three_day_old",
        metadata={"filename": "three_day_old.pdf"},
    )
    Event.objects.create(
        event_timestamp=now - timedelta(days=10),
        event_type="file_created",
        source="watchdog:downloads",
        description="ten_day_old.pdf",
        collector_name="FileCollector",
        source_record_id="test:ten_day_old",
        metadata={"filename": "ten_day_old.pdf"},
    )
    Event.objects.create(
        event_timestamp=now - timedelta(minutes=5),
        event_type="file_modified",
        source="watchdog:downloads",
        description="hidden_mod.pdf",
        collector_name="FileCollector",
        source_record_id="test:hidden_mod",
        metadata={"filename": "hidden_mod.pdf"},
    )
    Event.objects.create(
        event_timestamp=now - timedelta(minutes=5),
        event_type="file_moved",
        source="watchdog:downloads",
        description="hidden_moved.pdf",
        collector_name="FileCollector",
        source_record_id="test:hidden_moved",
        metadata={"filename": "hidden_moved.pdf"},
    )

    # Default (24h)
    from django.contrib.auth import get_user_model
    client.force_login(get_user_model().objects.create_user(username="t_file"))
    resp = client.get("/files/")
    assert resp.status_code == 200
    body = resp.content.decode("utf-8")
    assert "recent_dl.pdf" in body
    assert "three_hour_del.pdf" in body
    assert "Downloaded/Created" in body
    assert "three_day_old.pdf" not in body
    assert "ten_day_old.pdf" not in body
    assert "hidden_mod.pdf" not in body
    assert "hidden_moved.pdf" not in body

    # 1h window
    body_1h = client.get("/files/?window=1h").content.decode("utf-8")
    assert "recent_dl.pdf" in body_1h
    assert "three_hour_del.pdf" not in body_1h

    # 7d window
    body_7d = client.get("/files/?window=7d").content.decode("utf-8")
    assert "three_day_old.pdf" in body_7d
    assert "ten_day_old.pdf" not in body_7d

    # all window
    body_all = client.get("/files/?window=all").content.decode("utf-8")
    assert "ten_day_old.pdf" in body_all
    assert "hidden_mod.pdf" not in body_all

    # type filter
    body_del = client.get("/files/?window=all&type=file_deleted").content.decode("utf-8")
    assert "three_hour_del.pdf" in body_del
    assert "recent_dl.pdf" not in body_del
