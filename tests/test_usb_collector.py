"""
tests/test_usb_collector.py -- Unit tests for Windows USB/PnP collector.
Verifies VID/PID extraction, _read_new_events() with mocked win32evtlog,
and event model persistence via ingest_event().
"""
from datetime import datetime, timezone
from types import SimpleNamespace
from unittest.mock import MagicMock
import pytest
from collectors.usb_collector import USBCollector, _extract_vid_pid


def test_extract_vid_pid():
    """Test regex extraction of Vendor ID and Product ID."""
    hw_id = "USB\\VID_0781&PID_5583\\4C530001230411112233"
    vid, pid = _extract_vid_pid(hw_id)
    assert vid == "0781"
    assert pid == "5583"

    hw_id_lower = "usb\\vid_05ac&pid_12a8\\123456"
    vid, pid = _extract_vid_pid(hw_id_lower)
    assert vid == "05AC"
    assert pid == "12A8"

    no_match = "ACPI\\VEN_PNP&DEV_0A08"
    vid, pid = _extract_vid_pid(no_match)
    assert vid == ""
    assert pid == ""


@pytest.mark.django_db
def test_usb_collector_read_new_events_mocked():
    """Test _read_new_events processes connect and disconnect records from mocked win32evtlog."""
    collector = USBCollector({"usb_poll_interval_seconds": 1})

    now = datetime.now(timezone.utc)
    fake_connect = SimpleNamespace(
        RecordNumber=501,
        EventID=400,
        SourceName="Microsoft-Windows-Kernel-PnP",
        ComputerName="LAB-PC",
        TimeGenerated=now,
        StringInserts=["USB\\VID_0781&PID_5583\\SERIAL001", "SanDisk Ultra"],
    )
    fake_disconnect = SimpleNamespace(
        RecordNumber=502,
        EventID=430,
        SourceName="Microsoft-Windows-Kernel-PnP",
        ComputerName="LAB-PC",
        TimeGenerated=now,
        StringInserts=["USB\\VID_0781&PID_5583\\SERIAL001", "Removed"],
    )

    mock_win32evtlog = MagicMock()
    mock_win32evtlog.EVENTLOG_BACKWARDS_READ = 1
    mock_win32evtlog.EVENTLOG_SEQUENTIAL_READ = 2
    mock_win32evtlog.OpenEventLog.return_value = MagicMock()
    mock_win32evtlog.ReadEventLog.return_value = [fake_connect, fake_disconnect]

    collector._read_new_events(mock_win32evtlog, MagicMock())
    mock_win32evtlog.CloseEventLog.assert_called_once()

    from database_app.models import Device, Event
    dev = Device.objects.filter(device_id="USB\\VID_0781&PID_5583\\SERIAL001").first()
    assert dev is not None
    assert dev.vendor_id == "0781"
    assert dev.product_id == "5583"

    ev_conn = Event.objects.filter(source_record_id="Microsoft-Windows-Kernel-PnP#501").first()
    ev_disc = Event.objects.filter(source_record_id="Microsoft-Windows-Kernel-PnP#502").first()
    assert ev_conn is not None and ev_conn.event_type == "usb_connected"
    assert ev_disc is not None and ev_disc.event_type == "usb_disconnected"


@pytest.mark.django_db
def test_usb_collector_store_event():
    """Test persisting USB connected and disconnected events creates Device and Event records."""
    collector = USBCollector({"usb_poll_interval_seconds": 1})
    collector.initialize()

    ts = datetime.now(timezone.utc)
    collector._store_event(
        event_timestamp=ts,
        event_type="usb_connected",
        source="FORENSIC-PC/Kernel-PnP",
        device_id="USB\\VID_0781&PID_5583\\TEST101",
        vendor_id="0781",
        product_id="5583",
        description="SanDisk Ultra USB 3.0",
        source_record_id="PnP#9991",
        metadata={"event_id": 400, "record_number": 9991},
    )

    from database_app.models import Event, Device
    device = Device.objects.filter(device_id="USB\\VID_0781&PID_5583\\TEST101").first()
    assert device is not None
    assert device.vendor_id == "0781"
    assert device.product_id == "5583"

    event = Event.objects.filter(source_record_id="PnP#9991").first()
    assert event is not None
    assert event.event_type == "usb_connected"
    assert event.device == device


@pytest.mark.django_db
def test_usb_collector_process_evt_xml():
    """Test EvtRender XML parsing path for Windows EvtSubscribe events."""
    collector = USBCollector({"usb_poll_interval_seconds": 1})
    xml = """<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
      <System>
        <Provider Name="Microsoft-Windows-Kernel-PnP"/>
        <EventID>400</EventID>
        <EventRecordID>777</EventRecordID>
        <TimeCreated SystemTime="2026-11-30T09:00:00.000000Z"/>
        <Computer>LAB-HOST</Computer>
      </System>
      <EventData>
        <Data Name="DeviceInstanceId">USB\\VID_0951&amp;PID_1666\\ Kingston01</Data>
      </EventData>
    </Event>"""
    collector._process_evt_xml(xml)

    from database_app.models import Device, Event
    ev = Event.objects.filter(source_record_id="Microsoft-Windows-Kernel-PnP#777").first()
    assert ev is not None
    assert ev.event_type == "usb_connected"
    dev = Device.objects.filter(vendor_id="0951", product_id="1666").first()
    assert dev is not None


@pytest.mark.django_db
def test_usb_connect_disconnect_reconnect_and_second_device():
    """Simulate pen drive connect -> disconnect -> reconnect -> second USB device."""
    from datetime import timedelta
    from django.test import Client
    from database_app.models import Device, DeviceIdentifier, Event, SecurityAlert

    pendrive = {
        "device_id": "USB\\VID_0781&PID_5583\\SNDK998877",
        "hardware_id": "USB\\VID_0781&PID_5583",
        "device_name": "SanDisk Ultra USB 3.0",
        "manufacturer": "SanDisk",
        "serial_number": "SNDK998877",
        "vid": "0781",
        "pid": "5583",
        "device_type": "pen_drive",
        "status": "OK",
    }
    ext_hdd = {
        "device_id": "USB\\VID_1058&PID_25A2\\WD112233",
        "hardware_id": "USB\\VID_1058&PID_25A2",
        "device_name": "WD Elements External HDD",
        "manufacturer": "Western Digital",
        "serial_number": "WD112233",
        "vid": "1058",
        "pid": "25A2",
        "device_type": "external_hdd",
        "status": "OK",
    }

    attached = [pendrive]
    collector = USBCollector({}, enumerator=lambda: list(attached))
    t0 = datetime(2026, 6, 1, 10, 0, 0, tzinfo=timezone.utc)

    # 1. Connect pen drive
    r1 = collector.poll_usb_snapshot(now=t0)
    assert r1["connected"] == 1
    dev1 = Device.objects.get(device_id=pendrive["device_id"])
    assert dev1.metadata["device_name"] == "SanDisk Ultra USB 3.0"
    assert dev1.metadata["manufacturer"] == "SanDisk"
    assert dev1.metadata["connection_status"] == "connected"
    assert dev1.metadata["classification"] == "Unknown Device"
    assert DeviceIdentifier.objects.filter(device=dev1, kind="usb_serial", value="SNDK998877").exists()
    assert SecurityAlert.objects.filter(alert_type="USB_POLICY_ALERT", affected_asset=pendrive["device_id"]).exists()

    # 2. Disconnect pen drive
    attached = []
    r2 = collector.poll_usb_snapshot(now=t0 + timedelta(seconds=30))
    assert r2["disconnected"] == 1
    dev1.refresh_from_db()
    assert dev1.metadata["connection_status"] == "disconnected"
    disc_ev = Event.objects.filter(device=dev1, event_type="usb_disconnected").first()
    assert disc_ev is not None
    assert disc_ev.metadata["connection_duration_seconds"] == 30.0

    # 3. Reconnect same pen drive -> preserves same Device identity
    attached = [pendrive]
    collector.poll_usb_snapshot(now=t0 + timedelta(seconds=60))
    dev1.refresh_from_db()
    assert Device.objects.filter(device_id=pendrive["device_id"]).count() == 1
    assert dev1.metadata["connect_count"] == 2
    assert Event.objects.filter(device=dev1, event_type="usb_connected").count() == 2

    # 4. Connect second different USB device -> identified separately
    attached = [pendrive, ext_hdd]
    collector.poll_usb_snapshot(now=t0 + timedelta(seconds=90))
    dev2 = Device.objects.get(device_id=ext_hdd["device_id"])
    assert dev2.id != dev1.id
    assert dev2.device_type == "external_hdd"

    # 5. Dashboard /usb/ & /usb/live-summary/
    client = Client()
    from django.contrib.auth import get_user_model
    client.force_login(get_user_model().objects.create_user(username="t_usb"))
    page = client.get("/usb/")
    assert page.status_code == 200
    html = page.content.decode("utf-8")
    assert "SanDisk Ultra USB 3.0" in html
    assert "Suspicious Device Alerts" in html
    assert "Device Activity Timeline" in html

    summary = client.get("/usb/live-summary/?q=Western").json()
    assert summary["overview"]["total_devices"] == 2
    assert summary["overview"]["connected_devices"] == 2
    assert len(summary["devices"]) == 1
    assert summary["devices"][0]["manufacturer"] == "Western Digital"


@pytest.mark.django_db
def test_usb_policy_unauthorized_and_flapping_suspicious():
    """Verify Unauthorized Device and Suspicious Activity (flapping + after-hours) policies."""
    from datetime import timedelta
    from collectors.usb_collector import evaluate_usb_policy
    from database_app.models import Device, Event

    dev = Device.objects.create(
        device_id="USB\\VID_ABCD&PID_1234\\SER1",
        device_type="pen_drive",
        vendor_id="ABCD",
        product_id="1234",
        metadata={"serial_number": "SER1"},
    )
    t0 = datetime(2026, 6, 1, 2, 30, 0, tzinfo=timezone.utc)

    # Not in authorized_devices -> Unauthorized Device
    cls, reasons, sev = evaluate_usb_policy(
        dev,
        "usb_connected",
        t0,
        policy_cfg={"authorized_devices": ["0781:5583"], "working_hours_enabled": False},
        is_new_device=False,
    )
    assert cls == "Unauthorized Device"
    assert sev == "medium"
    assert any("authorized_devices" in r for r in reasons)

    # Authorized device -> Known Device
    cls_ok, _, _ = evaluate_usb_policy(
        dev,
        "usb_connected",
        t0,
        policy_cfg={"authorized_devices": ["ABCD:1234"], "working_hours_enabled": False},
        is_new_device=False,
    )
    assert cls_ok == "Known Device"

    # Flapping burst (>= 4 events in 5 min) -> Suspicious Activity
    for i in range(3):
        Event.objects.create(
            event_timestamp=t0 - timedelta(seconds=30 * (i + 1)),
            collector_name="USBCollector",
            event_type="usb_connected" if i % 2 == 0 else "usb_disconnected",
            device=dev,
            source="test",
        )
    cls_flap, flap_reasons, flap_sev = evaluate_usb_policy(
        dev,
        "usb_connected",
        t0,
        policy_cfg={"authorized_devices": ["ABCD:1234"], "flap_threshold_count": 4, "flap_window_minutes": 5},
        is_new_device=False,
    )
    assert cls_flap == "Suspicious Activity"
    assert flap_sev == "high"
    assert any("Repeated USB connect/disconnect" in r for r in flap_reasons)
