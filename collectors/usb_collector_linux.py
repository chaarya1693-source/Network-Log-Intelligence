"""
collectors/usb_collector_linux.py -- Linux USB device collector using pyudev.

Monitors kernel udev netlink events (subsystem='usb', device_type='usb_device',
actions 'add' / 'remove') via an injectable USBEventSource abstraction so unit
tests can supply fake udev events without physical USB hardware.

Also performs a read-only one-shot backfill from `journalctl -k` (or `dmesg`)
on initialize() to capture USB events that occurred before collector startup.
"""
from __future__ import annotations

import logging
import re
import shutil
import subprocess
import time
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Dict, List, Optional

from collectors.base_collector import BaseCollector

logger = logging.getLogger('collectors')

_RE_DMESG_USB_NEW = re.compile(
    r'New USB device found,\s*idVendor=([0-9a-fA-F]{4}),\s*idProduct=([0-9a-fA-F]{4})'
)
_RE_DMESG_SERIAL = re.compile(r'SerialNumber:\s*(\S+)')
_RE_DMESG_PRODUCT = re.compile(r'Product:\s*(.+)')
_RE_DMESG_MANUF = re.compile(r'Manufacturer:\s*(.+)')
_RE_DMESG_DISCONNECT = re.compile(r'USB disconnect,\s*device number\s*(\d+)')


@dataclass
class USBDeviceEvent:
    """Normalized representation of a udev USB device event."""
    action: str          # 'add' or 'remove'
    devpath: str
    vid: str = ''
    pid: str = ''
    serial: str = ''
    vendor: str = ''
    model: str = ''
    busnum: str = ''
    devnum: str = ''
    timestamp: datetime = field(default_factory=lambda: datetime.now(timezone.utc))


class USBEventSource(ABC):
    """Abstract source of USBDeviceEvent records (real pyudev or fake for tests)."""

    @abstractmethod
    def start(self) -> bool:
        """Prepare the event source. Return True if ready."""
        ...

    @abstractmethod
    def poll(self, timeout: float = 1.0) -> Optional[USBDeviceEvent]:
        """Wait up to `timeout` seconds for the next event, or return None."""
        ...

    def stop(self) -> None:
        """Release resources."""
        return None


class PyudevEventSource(USBEventSource):
    """Real Linux udev monitor using pyudev."""

    def __init__(self) -> None:
        self._monitor = None

    def start(self) -> bool:
        try:
            import pyudev  # type: ignore[import]
            ctx = pyudev.Context()
            monitor = pyudev.Monitor.from_netlink(ctx)
            monitor.filter_by(subsystem='usb', device_type='usb_device')
            monitor.start()
            self._monitor = monitor
            return True
        except Exception as exc:
            logger.error(f"PyudevEventSource: failed to start udev monitor: {exc}")
            return False

    def poll(self, timeout: float = 1.0) -> Optional[USBDeviceEvent]:
        if self._monitor is None:
            return None
        device = self._monitor.poll(timeout=timeout)
        if device is None:
            return None
        action = getattr(device, 'action', '')
        if action not in ('add', 'remove'):
            return None
        props = device.properties
        return USBDeviceEvent(
            action=action,
            devpath=props.get('DEVPATH', device.device_path or ''),
            vid=str(props.get('ID_VENDOR_ID', '')).upper(),
            pid=str(props.get('ID_MODEL_ID', '')).upper(),
            serial=str(props.get('ID_SERIAL_SHORT', props.get('ID_SERIAL', ''))),
            vendor=str(props.get('ID_VENDOR', '')).replace('_', ' '),
            model=str(props.get('ID_MODEL', '')).replace('_', ' '),
            busnum=str(props.get('BUSNUM', '')),
            devnum=str(props.get('DEVNUM', '')),
            timestamp=datetime.now(timezone.utc),
        )


def parse_kernel_usb_backfill(lines: List[str]) -> List[dict]:
    """
    Parse kernel log lines (from `journalctl -k` or `dmesg`) for USB connect/disconnect
    events that occurred prior to collector startup. Read-only, best-effort.
    """
    events: List[dict] = []
    for idx, line in enumerate(lines):
        m_new = _RE_DMESG_USB_NEW.search(line)
        if m_new:
            vid = m_new.group(1).upper()
            pid = m_new.group(2).upper()
            events.append({
                'event_type': 'usb_connected',
                'vid': vid,
                'pid': pid,
                'line': line.strip(),
                'line_index': idx,
            })
            continue
        m_disc = _RE_DMESG_DISCONNECT.search(line)
        if m_disc:
            events.append({
                'event_type': 'usb_disconnected',
                'devnum': m_disc.group(1),
                'line': line.strip(),
                'line_index': idx,
            })
    return events


class LinuxUSBCollector(BaseCollector):
    """
    Monitors Linux USB device add/remove events via pyudev (or an injected
    USBEventSource for testing) and pairs add/remove events to compute
    connection duration.
    """

    def __init__(self, config: dict):
        super().__init__(config)
        self._poll_timeout = float(config.get('usb_poll_interval_seconds', 1.0))
        self._event_source: USBEventSource = config.get('event_source') or PyudevEventSource()
        self._backfill_enabled = bool(config.get('usb_backfill_enabled', True))
        # Track active connections by devpath (or serial fallback) -> connect timestamp
        self._active_connections: Dict[str, datetime] = {}

    @property
    def name(self) -> str:
        return 'USBCollector'

    def initialize(self) -> bool:
        ok = self._event_source.start()
        if not ok:
            self.report_error("USB event source failed to initialize (check pyudev / udev permissions)")
            return False
        if self._backfill_enabled:
            self._run_backfill()
        logger.info(f"{self.name}: Linux udev USB monitor initialized")
        return True

    def _run_backfill(self) -> int:
        """One-shot read-only journalctl -k / dmesg backfill for pre-startup USB events."""
        lines: List[str] = []
        journalctl = shutil.which('journalctl')
        dmesg = shutil.which('dmesg')
        try:
            if journalctl:
                res = subprocess.run(
                    [journalctl, '-k', '--no-pager', '-n', '200'],
                    capture_output=True, text=True, timeout=5,
                )
                if res.returncode == 0:
                    lines = res.stdout.splitlines()
            elif dmesg:
                res = subprocess.run(
                    [dmesg],
                    capture_output=True, text=True, timeout=5,
                )
                if res.returncode == 0:
                    lines = res.stdout.splitlines()[-200:]
        except Exception as exc:
            logger.debug(f"{self.name}: kernel backfill skipped: {exc}")
            return 0

        parsed = parse_kernel_usb_backfill(lines)
        stored = 0
        for item in parsed:
            evt_type = item['event_type']
            vid = item.get('vid', '')
            pid = item.get('pid', '')
            dev_id = f"USB:VID_{vid}&PID_{pid}" if vid and pid else f"USB:KERNEL_{item.get('devnum', item['line_index'])}"
            if self._store_event(
                event_timestamp=datetime.now(timezone.utc),
                event_type=evt_type,
                source='linux/kernel-backfill',
                device_id=dev_id,
                vendor_id=vid,
                product_id=pid,
                description=item['line'][:500],
                source_record_id=f"backfill:{evt_type}:{dev_id}:{item['line_index']}",
                metadata={'backfill': True, 'raw_line': item['line']},
            ):
                stored += 1
        return stored

    def _collect_loop(self):
        """Poll the USBEventSource until stopped."""
        try:
            while self._running:
                try:
                    ev = self._event_source.poll(timeout=self._poll_timeout)
                    if ev is not None:
                        self.handle_udev_event(ev)
                except Exception as exc:
                    self.report_error(f"Error polling USB event source: {exc}", exc)
                    time.sleep(0.5)
        finally:
            self._event_source.stop()

    def handle_udev_event(self, ev: USBDeviceEvent) -> bool:
        """Process a single USBDeviceEvent (add or remove) and persist it."""
        conn_key = ev.devpath or ev.serial or f"{ev.vid}:{ev.pid}:{ev.busnum}:{ev.devnum}"
        ts = ev.timestamp or datetime.now(timezone.utc)
        if ts.tzinfo is None:
            ts = ts.replace(tzinfo=timezone.utc)

        duration_seconds: Optional[float] = None
        if ev.action == 'add':
            evt_type = 'usb_connected'
            self._active_connections[conn_key] = ts
        elif ev.action == 'remove':
            evt_type = 'usb_disconnected'
            started_at = self._active_connections.pop(conn_key, None)
            if started_at is not None:
                duration_seconds = max(0.0, (ts - started_at).total_seconds())
        else:
            return False

        if ev.vid and ev.pid:
            device_id = f"USB\\VID_{ev.vid}&PID_{ev.pid}\\{ev.serial or ev.devnum or '0'}"
        else:
            device_id = f"USB\\DEVPATH\\{conn_key}"[:256]

        desc_parts = [p for p in (ev.vendor, ev.model) if p]
        desc = ' '.join(desc_parts) if desc_parts else f"USB device {ev.vid}:{ev.pid}".strip()
        if duration_seconds is not None:
            desc += f" (connected {duration_seconds:.1f}s)"

        ts_tag = ts.strftime('%Y%m%dT%H%M%S%f')
        source_record_id = f"udev:{ev.action}:{conn_key}:{ts_tag}"

        metadata = {
            'action': ev.action,
            'devpath': ev.devpath,
            'vid': ev.vid,
            'pid': ev.pid,
            'serial': ev.serial,
            'vendor': ev.vendor,
            'model': ev.model,
            'busnum': ev.busnum,
            'devnum': ev.devnum,
        }
        if duration_seconds is not None:
            metadata['connection_duration_seconds'] = round(duration_seconds, 3)

        return self._store_event(
            event_timestamp=ts,
            event_type=evt_type,
            source='linux/udev',
            device_id=device_id,
            vendor_id=ev.vid,
            product_id=ev.pid,
            description=desc[:500],
            source_record_id=source_record_id,
            metadata=metadata,
        )

    def _store_event(
        self,
        event_timestamp: datetime,
        event_type: str,
        source: str,
        device_id: str,
        vendor_id: str,
        product_id: str,
        description: str,
        source_record_id: str,
        metadata: dict,
    ) -> bool:
        """Persist USB event and Device record via ingest_event()."""
        import django
        import os
        os.environ.setdefault('DJANGO_SETTINGS_MODULE', 'forensics_core.settings')
        try:
            django.setup()
        except Exception:
            pass

        from database_app.models import Device
        from forensics_core.ingest import ingest_event

        try:
            device, _ = Device.objects.get_or_create(
                device_id=device_id,
                defaults={
                    'device_type': 'usb',
                    'vendor_id': vendor_id,
                    'product_id': product_id,
                    'description': description,
                },
            )
            device.last_seen = event_timestamp
            device.save(update_fields=['last_seen'])
        except Exception:
            device = None

        raw = {
            'event_timestamp': event_timestamp,
            'event_type': event_type,
            'source': source,
            'description': description,
            'source_record_id': source_record_id,
            'collector_name': self.name,
            'device_id': device_id,
            'vendor_id': vendor_id,
            'product_id': product_id,
            'metadata': metadata,
        }
        try:
            _, created = ingest_event(raw, device=device)
            if created:
                self._increment_events()
            return created
        except Exception as exc:
            self.report_error(f"Failed to store Linux USB event: {exc}", exc)
            return False
