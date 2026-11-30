"""
collectors/usb_collector.py -- Windows USB/PnP event collector using win32evtlog.
Monitors Microsoft-Windows-Kernel-PnP/Device Management channel via EvtSubscribe.

STATUS: UNVERIFIED on real Windows USB hardware (tested via mocked unit tests only).
For Linux environments, use collectors/usb_collector_linux.py (LinuxUSBCollector).
"""
import logging
import re
import time
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from typing import Optional

from collectors.base_collector import BaseCollector

logger = logging.getLogger('collectors')

# Windows Event IDs for USB device events
USB_CONNECT_IDS = {400, 410, 420}      # Device enumerated / started
USB_DISCONNECT_IDS = {430, 440}         # Device removed / disabled
USB_INSTALL_IDS = {20001, 20003}        # Driver installed


def _extract_vid_pid(hardware_id_str: str):
    """Extract VID/PID from hardware ID string like VID_05AC&PID_12A0."""
    vid, pid = '', ''
    if not hardware_id_str:
        return vid, pid
    m = re.search(r'VID_([0-9A-Fa-f]{4})', hardware_id_str, re.IGNORECASE)
    if m:
        vid = m.group(1).upper()
    m = re.search(r'PID_([0-9A-Fa-f]{4})', hardware_id_str, re.IGNORECASE)
    if m:
        pid = m.group(1).upper()
    return vid, pid


class USBCollector(BaseCollector):
    """
    Monitors Windows Event Log channel for USB connection/disconnection events.
    Uses pywin32 (win32evtlog) to read event records.
    """

    CHANNEL = 'Microsoft-Windows-Kernel-PnP/Device Management'

    def __init__(self, config: dict):
        super().__init__(config)
        self._poll_interval = config.get('usb_poll_interval_seconds', 3)
        self._seen_record_ids: set = set()
        self._last_record_number = 0

    @property
    def name(self) -> str:
        return 'USBCollector'

    def initialize(self) -> bool:
        try:
            import win32evtlog  # noqa: F401
            logger.info(f"{self.name}: win32evtlog available")
            return True
        except ImportError:
            self.report_error("win32evtlog not available — install pywin32")
            return False

    def _collect_loop(self):
        """
        Subscribe to Microsoft-Windows-Kernel-PnP/Device Management via EvtSubscribe.
        Falls back to polling _read_new_events if EvtSubscribe is unavailable.
        """
        import win32evtlog

        if hasattr(win32evtlog, 'EvtSubscribe'):
            query = '*[System[(EventID=400 or EventID=410 or EventID=420 or EventID=430 or EventID=440)]]'
            def _on_event(action, context, event_handle):
                if action == win32evtlog.EvtSubscribeActionDeliver:
                    try:
                        xml_str = win32evtlog.EvtRender(event_handle, win32evtlog.EvtRenderEventXml)
                        self._process_evt_xml(xml_str)
                    except Exception as exc:
                        self.report_error(f"EvtRender error: {exc}", exc)
                return 0

            try:
                sub = win32evtlog.EvtSubscribe(
                    self.CHANNEL,
                    win32evtlog.EvtSubscribeToFutureEvents,
                    None,
                    _on_event,
                    None,
                    query,
                )
                try:
                    while self._running:
                        time.sleep(self._poll_interval)
                finally:
                    win32evtlog.EvtClose(sub)
                return
            except Exception as exc:
                logger.warning(f"{self.name}: EvtSubscribe failed ({exc}); falling back to poll")

        import win32con
        while self._running:
            try:
                self._read_new_events(win32evtlog, win32con)
            except Exception as exc:
                self.report_error(f"Error reading event log: {exc}", exc)
            time.sleep(self._poll_interval)

    def _process_evt_xml(self, xml_str: str):
        """Parse Windows Event Log XML from EvtRender and store USB event."""
        root = ET.fromstring(xml_str)
        ns = {'e': 'http://schemas.microsoft.com/win/2004/08/events/event'}
        sys_el = root.find('e:System', ns)
        event_id = int(sys_el.findtext('e:EventID', default='0', namespaces=ns))
        record_id = sys_el.findtext('e:EventRecordID', default='0', namespaces=ns)
        computer = sys_el.findtext('e:Computer', default='localhost', namespaces=ns)
        provider_el = sys_el.find('e:Provider', ns)
        source_name = provider_el.attrib.get('Name', 'Kernel-PnP') if provider_el is not None else 'Kernel-PnP'
        time_el = sys_el.find('e:TimeCreated', ns)
        ts_str = time_el.attrib.get('SystemTime', '') if time_el is not None else ''
        try:
            ts = datetime.fromisoformat(ts_str.replace('Z', '+00:00'))
        except Exception:
            ts = datetime.now(timezone.utc)

        data_items = [el.text for el in root.findall('.//e:EventData/e:Data', ns) if el.text]
        hw_ids = [s for s in data_items if 'VID_' in s.upper()]
        vid, pid = _extract_vid_pid(hw_ids[0]) if hw_ids else ('', '')
        device_id_str = hw_ids[0][:256] if hw_ids else f"USB_{source_name}_{record_id}"
        if event_id in USB_DISCONNECT_IDS:
            evt_type = 'usb_disconnected'
        elif event_id in USB_CONNECT_IDS or event_id in USB_INSTALL_IDS:
            evt_type = 'usb_connected'
        else:
            return

        self._store_event(
            event_timestamp=ts,
            event_type=evt_type,
            source=f"{computer}/{source_name}",
            device_id=device_id_str,
            vendor_id=vid,
            product_id=pid,
            description=' | '.join(data_items)[:500],
            source_record_id=f"{source_name}#{record_id}",
            metadata={'event_id': event_id, 'record_number': record_id, 'raw_data': data_items[:10]},
        )

    def _read_new_events(self, win32evtlog, win32con):
        """Read new events from PnP channel since last check."""
        try:
            handle = win32evtlog.OpenEventLog(None, self.CHANNEL)
        except Exception as e:
            # Try alternative channel name
            try:
                handle = win32evtlog.OpenEventLog(None, 'System')
                logger.info(f"{self.name}: using System channel (PnP channel unavailable: {e})")
            except Exception as e2:
                self.report_error(f"Cannot open event log: {e2}", e2)
                return

        try:
            flags = win32evtlog.EVENTLOG_BACKWARDS_READ | win32evtlog.EVENTLOG_SEQUENTIAL_READ
            events = win32evtlog.ReadEventLog(handle, flags, 0)
            new_count = 0
            for event in (events or []):
                record_id = getattr(event, 'RecordNumber', 0)
                if record_id in self._seen_record_ids:
                    continue
                self._seen_record_ids.add(record_id)
                event_id = event.EventID & 0xFFFF
                # Filter to USB-relevant event IDs from System channel
                # From PnP channel: check source name
                source = getattr(event, 'SourceName', '')
                if 'PnP' not in source and 'PnPDevice' not in source and 'DriverFrameworks' not in source:
                    # In System channel, filter more loosely
                    if event_id not in {7036, 7045, 10400, 10401}:
                        continue
                self._process_event(event, event_id)
                new_count += 1
                if new_count >= 100:  # Batch limit
                    break
            if new_count:
                logger.debug(f"{self.name}: processed {new_count} new USB events")
        finally:
            win32evtlog.CloseEventLog(handle)

    def _process_event(self, event, event_id: int):
        """Convert win32 event record to forensic Event model entry."""
        try:
            # Extract timestamp
            time_gen = event.TimeGenerated
            if hasattr(time_gen, 'timestamp'):
                ts = datetime.fromtimestamp(time_gen.timestamp(), tz=timezone.utc)
            else:
                ts = datetime.now(timezone.utc)

            # Extract strings/data
            strings = list(event.StringInserts or [])
            raw_description = ' | '.join(str(s) for s in strings if s)
            source_name = getattr(event, 'SourceName', 'Unknown')
            computer = getattr(event, 'ComputerName', 'localhost')
            record_number = getattr(event, 'RecordNumber', 0)
            source_record_id = f"{source_name}#{record_number}"

            # Determine USB event type
            if event_id in USB_DISCONNECT_IDS:
                evt_type = 'usb_disconnected'
            else:
                evt_type = 'usb_connected'

            # Extract hardware ID if present
            hardware_ids = [s for s in strings if isinstance(s, str) and 'VID_' in s.upper()]
            vid, pid = '', ''
            device_id_str = f"USB_{source_name}_{record_number}"
            if hardware_ids:
                vid, pid = _extract_vid_pid(hardware_ids[0])
                device_id_str = hardware_ids[0][:256]

            self._store_event(
                event_timestamp=ts,
                event_type=evt_type,
                source=f"{computer}/{source_name}",
                device_id=device_id_str,
                vendor_id=vid,
                product_id=pid,
                description=raw_description[:500],
                source_record_id=source_record_id,
                metadata={
                    'event_id': event_id,
                    'record_number': record_number,
                    'source_name': source_name,
                    'computer': computer,
                    'raw_strings': strings[:10],
                }
            )
        except Exception as exc:
            self.report_error(f"Failed to process event record: {exc}", exc)

    def _store_event(self, event_timestamp, event_type, source, device_id,
                     vendor_id, product_id, description, source_record_id, metadata):
        """Persist event to database with deduplication."""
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
                }
            )
            device.last_seen = event_timestamp
            device.save(update_fields=['last_seen'])
        except Exception:
            device = None

        try:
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
            _, created = ingest_event(raw, device=device)
            if created:
                self._increment_events()
        except Exception as exc:
            self.report_error(f"Failed to store event: {exc}", exc)
