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
