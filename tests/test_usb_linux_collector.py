"""
tests/test_usb_linux_collector.py -- Unit tests for LinuxUSBCollector.
Injects fake udev events via USBEventSource to verify add/remove pairing,
connection duration calculation, kernel backfill parsing, and platform factory.
"""
from datetime import datetime, timedelta, timezone
from typing import Optional
import pytest

from collectors.usb_collector_linux import (
    LinuxUSBCollector,
    USBDeviceEvent,
    USBEventSource,
    parse_kernel_usb_backfill,
)
from collectors.usb_collector_factory import create_usb_collector


class FakeUSBEventSource(USBEventSource):
    """In-memory fake udev event source for deterministic testing."""

    def __init__(self, events):
        self._events = list(events)
        self.started = False
        self.stopped = False

    def start(self) -> bool:
        self.started = True
        return True

    def poll(self, timeout: float = 1.0) -> Optional[USBDeviceEvent]:
        if self._events:
            return self._events.pop(0)
        return None

    def stop(self) -> None:
        self.stopped = True


@pytest.mark.django_db
def test_linux_usb_add_remove_pairing_and_duration():
    """Test LinuxUSBCollector pairs add/remove by devpath and records duration."""
    t_add = datetime(2026, 11, 30, 10, 0, 0, tzinfo=timezone.utc)
    t_rem = t_add + timedelta(seconds=45)

    devpath = "/devices/pci0000:00/0000:00:14.0/usb2/2-1"
    fake_source = FakeUSBEventSource([
        USBDeviceEvent(
            action="add",
            devpath=devpath,
            vid="0781",
            pid="5583",
            serial="4C53000123",
            vendor="SanDisk",
            model="Ultra",
            busnum="002",
            devnum="003",
            timestamp=t_add,
        ),
        USBDeviceEvent(
            action="remove",
            devpath=devpath,
            vid="0781",
            pid="5583",
            serial="4C53000123",
            vendor="SanDisk",
            model="Ultra",
            busnum="002",
            devnum="003",
            timestamp=t_rem,
        ),
    ])

    collector = LinuxUSBCollector({
        "event_source": fake_source,
        "usb_backfill_enabled": False,
    })
    assert collector.initialize() is True
    assert fake_source.started is True

    ev1 = fake_source.poll()
    ev2 = fake_source.poll()
    assert collector.handle_udev_event(ev1) is True
    assert collector.handle_udev_event(ev2) is True

    from database_app.models import Device, Event
    dev = Device.objects.filter(device_id__contains="VID_0781&PID_5583").first()
    assert dev is not None
    assert dev.vendor_id == "0781"
    assert dev.product_id == "5583"

    conn = Event.objects.filter(event_type="usb_connected", source="linux/udev").first()
    disc = Event.objects.filter(event_type="usb_disconnected", source="linux/udev").first()
    assert conn is not None
    assert disc is not None
    assert disc.metadata["connection_duration_seconds"] == 45.0


def test_parse_kernel_usb_backfill():
    """Test parsing journalctl -k / dmesg lines for pre-startup USB events."""
    lines = [
        "Nov 30 09:50:00 lab kernel: usb 2-1: New USB device found, idVendor=0781, idProduct=5583, bcdDevice= 1.00",
        "Nov 30 09:50:00 lab kernel: usb 2-1: Product: Ultra",
        "Nov 30 09:55:00 lab kernel: usb 2-1: USB disconnect, device number 3",
    ]
    parsed = parse_kernel_usb_backfill(lines)
    assert len(parsed) == 2
    assert parsed[0]["event_type"] == "usb_connected"
    assert parsed[0]["vid"] == "0781"
    assert parsed[0]["pid"] == "5583"
    assert parsed[1]["event_type"] == "usb_disconnected"
    assert parsed[1]["devnum"] == "3"


def test_usb_collector_factory_selects_platform(monkeypatch):
    """Test create_usb_collector selects LinuxUSBCollector on linux and USBCollector on win32."""
    import sys
    monkeypatch.setattr(sys, "platform", "linux")
    col_linux = create_usb_collector({"usb_backfill_enabled": False})
    assert isinstance(col_linux, LinuxUSBCollector)

    monkeypatch.setattr(sys, "platform", "win32")
    col_win = create_usb_collector({})
    from collectors.usb_collector import USBCollector
    assert isinstance(col_win, USBCollector)
