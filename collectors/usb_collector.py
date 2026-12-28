"""
collectors/usb_collector.py -- Windows USB/PnP Forensics & Monitoring Collector.

Combines Windows WMI/CIM USB device enumeration (Win32_PnPEntity + Win32_DiskDrive)
with win32evtlog (EvtSubscribe / ReadEventLog) to detect USB connections and
disconnections, extract device metadata, enforce policy-based security checks,
and ingest events through the centralized forensic pipeline.
For Linux environments, use collectors/usb_collector_linux.py (LinuxUSBCollector).
"""
from __future__ import annotations

import json
import logging
import re
import subprocess
import threading
import time
import xml.etree.ElementTree as ET
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Callable, Dict, List, Optional, Tuple

import yaml

from collectors.base_collector import BaseCollector

logger = logging.getLogger('collectors')

BASE_DIR = Path(__file__).resolve().parent.parent
SETTINGS_PATH = BASE_DIR / 'config' / 'settings.yaml'

# Windows Event IDs for USB device events
USB_CONNECT_IDS = {400, 410, 420}      # Device enumerated / started
USB_DISCONNECT_IDS = {430, 440}         # Device removed / disabled
USB_INSTALL_IDS = {20001, 20003}        # Driver installed


def _load_usb_policy_config() -> dict:
    """Load collection_rules.usb_monitoring from config/settings.yaml."""
    if SETTINGS_PATH.exists():
        try:
            with open(SETTINGS_PATH, 'r', encoding='utf-8') as f:
                data = yaml.safe_load(f) or {}
            return (data.get('collection_rules') or {}).get('usb_monitoring', {}) or {}
        except Exception:
            pass
    return {}


def _extract_vid_pid(hardware_id_str: str) -> Tuple[str, str]:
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


def _extract_serial_from_pnp_id(pnp_id: str) -> str:
    """Extract trailing USB serial from PNPDeviceID like USB\\VID_0781&PID_5583\\4C530001."""
    if not pnp_id:
        return ''
    parts = pnp_id.replace('/', '\\').split('\\')
    if len(parts) >= 3:
        candidate = parts[-1].strip()
        # Windows prefixes hub/port-derived IDs with '&' when no hardware serial exists
        if candidate and not candidate.startswith('&'):
            return candidate
    return ''


def _classify_usb_device_type(
    name: str,
    pnp_class: str = '',
    service: str = '',
    media_type: str = '',
) -> str:
    """Infer forensic USB device category without fabricating details."""
    text = f"{name} {pnp_class} {service} {media_type}".lower()
    if 'removable' in media_type.lower() or 'flash' in text or 'thumb' in text or 'pen' in text:
        return 'pen_drive'
    if 'external hard' in text or 'fixed hard' in text or 'hdd' in text or 'ssd' in text:
        return 'external_hdd'
    if 'usbstor' in text or 'mass storage' in text or 'diskdrive' in text or 'wpd' in text:
        return 'usb_storage'
    return 'usb_device'


def enumerate_windows_usb_devices(
    command_runner: Optional[Callable[[List[str]], subprocess.CompletedProcess]] = None,
) -> Optional[List[Dict[str, str]]]:
    """
    Enumerate currently attached Windows USB devices via targeted PowerShell CIM
    (Win32_PnPEntity + Win32_DiskDrive), returning normalized metadata dicts.
    Returns None on timeout/error so callers do NOT treat a failed scan as all
    devices being unplugged.
    """
    ps_script = (
        "$ErrorActionPreference='SilentlyContinue';"
        "$disks = @{};"
        "Get-CimInstance Win32_DiskDrive -Filter \"InterfaceType='USB'\" -Property PNPDeviceID,Model,MediaType,SerialNumber | ForEach-Object {"
        "  if ($_.PNPDeviceID) { $disks[$_.PNPDeviceID] = @{ Model=$_.Model; MediaType=$_.MediaType; Serial=$_.SerialNumber } }"
        "};"
        "$devs = Get-CimInstance Win32_PnPEntity -Filter \"PNPDeviceID LIKE 'USB%' AND Present=True\" "
        "-Property PNPDeviceID,HardwareID,Name,Manufacturer,PNPClass,Service,Status | ForEach-Object {"
        "  $hw = if ($_.HardwareID -and $_.HardwareID.Count -gt 0) { $_.HardwareID[0] } else { $_.PNPDeviceID };"
        "  [PSCustomObject]@{"
        "    PNPDeviceID = $_.PNPDeviceID;"
        "    HardwareID = $hw;"
        "    Name = $_.Name;"
        "    Manufacturer = $_.Manufacturer;"
        "    PNPClass = $_.PNPClass;"
        "    Service = $_.Service;"
        "    Status = $_.Status"
        "  }"
        "};"
        "@{ devices = @($devs); disks = $disks } | ConvertTo-Json -Depth 4 -Compress"
    )
    runner = command_runner or (
        lambda cmd: subprocess.run(cmd, capture_output=True, text=True, timeout=12)
    )
    try:
        res = runner(['powershell', '-NoProfile', '-NonInteractive', '-Command', ps_script])
        if res.returncode != 0 or not (res.stdout or '').strip():
            logger.debug("USBCollector: CIM enumeration returned empty/non-zero; keeping previous state")
            return None
        payload = json.loads(res.stdout)
    except Exception as exc:
        logger.debug(f"USBCollector: CIM enumeration skipped (keeping previous state): {exc}")
        return None

    raw_devs = payload.get('devices') or []
    if isinstance(raw_devs, dict):
        raw_devs = [raw_devs]
    disks_map = payload.get('disks') or {}

    results: List[Dict[str, str]] = []
    seen_ids = set()
    for item in raw_devs:
        pnp_id = str(item.get('PNPDeviceID') or '').strip()
        if not pnp_id or pnp_id in seen_ids:
            continue
        # Skip generic root hubs so forensic view focuses on peripheral/storage devices
        upper_id = pnp_id.upper()
        if 'ROOT_HUB' in upper_id:
            continue
        seen_ids.add(pnp_id)

        hw_id = str(item.get('HardwareID') or pnp_id).strip()
        vid, pid = _extract_vid_pid(pnp_id)
        if not vid and not pid:
            vid, pid = _extract_vid_pid(hw_id)
        name = str(item.get('Name') or '').strip() or 'Unknown USB Device'
        manufacturer = str(item.get('Manufacturer') or '').strip()
        pnp_class = str(item.get('PNPClass') or '').strip()
        service = str(item.get('Service') or '').strip()
        serial = _extract_serial_from_pnp_id(pnp_id)
        media_type = ''
        for d_key, d_info in disks_map.items():
            if serial and serial.lower() in str(d_key).lower():
                media_type = str((d_info or {}).get('MediaType') or '')
                if not serial and (d_info or {}).get('Serial'):
                    serial = str(d_info['Serial']).strip()
                break

        dev_type = _classify_usb_device_type(name, pnp_class, service, media_type)
        results.append({
            'device_id': pnp_id[:256],
            'hardware_id': hw_id[:256],
            'device_name': name[:200],
            'manufacturer': manufacturer[:200],
            'serial_number': serial[:128],
            'vid': vid,
            'pid': pid,
            'device_type': dev_type,
            'status': str(item.get('Status') or 'OK'),
        })
    return results


def evaluate_usb_policy(
    device,
    event_type: str,
    ts: datetime,
    policy_cfg: Optional[dict] = None,
    is_new_device: bool = False,
) -> Tuple[str, List[str], str]:
    """
    Evaluate USB security policy without assuming unknown devices are malicious.
    Returns (classification, reasons, severity).
    Classifications: 'Known Device', 'Unknown Device', 'Unauthorized Device', 'Suspicious Activity'.
    """
    from database_app.models import Event

    cfg = policy_cfg or _load_usb_policy_config()
    authorized = [str(x).strip().lower() for x in (cfg.get('authorized_devices') or []) if str(x).strip()]
    flap_threshold = int(cfg.get('flap_threshold_count', 4))
    flap_window_mins = int(cfg.get('flap_window_minutes', 5))
    wh_enabled = bool(cfg.get('working_hours_enabled', False))
    wh_start = str(cfg.get('working_hours_start', '08:00'))
    wh_end = str(cfg.get('working_hours_end', '20:00'))

    reasons: List[str] = []
    classification = 'Unknown Device' if is_new_device else 'Known Device'
    severity = 'low'

    if is_new_device:
        reasons.append('Previously unseen USB device (requires verification, not necessarily malicious)')

    if device is not None:
        meta = device.metadata if isinstance(device.metadata, dict) else {}
        serial = str(meta.get('serial_number') or '').lower()
        vid_pid = f"{device.vendor_id}:{device.product_id}".lower() if (device.vendor_id or device.product_id) else ''
        dev_id_lower = device.device_id.lower()

        if authorized:
            is_auth = (
                dev_id_lower in authorized
                or (serial and serial in authorized)
                or (vid_pid and vid_pid in authorized)
            )
            if not is_auth:
                classification = 'Unauthorized Device'
                severity = 'medium'
                reasons.append('Device is not in the configured authorized_devices allowlist')

        # Repeated connect/disconnect burst detection
        since_flap = ts - timedelta(minutes=flap_window_mins)
        recent_count = Event.objects.filter(
            device=device,
            event_type__in=['usb_connected', 'usb_disconnected'],
            event_timestamp__gte=since_flap,
            event_timestamp__lte=ts,
        ).count()
        if recent_count + 1 >= flap_threshold:
            classification = 'Suspicious Activity'
            severity = 'high'
            reasons.append(
                f"Repeated USB connect/disconnect activity ({recent_count + 1} events in {flap_window_mins} min)"
            )

    # Working hours policy check
    if wh_enabled and event_type == 'usb_connected':
        try:
            local_ts = ts.astimezone() if ts.tzinfo else ts
            hhmm = local_ts.strftime('%H:%M')
            if hhmm < wh_start or hhmm > wh_end:
                classification = 'Suspicious Activity'
                severity = 'high'
                reasons.append(f"USB connection at {hhmm} outside configured working hours ({wh_start}-{wh_end})")
        except Exception:
            pass

    return classification, reasons, severity


class USBCollector(BaseCollector):
    """
    Monitors Windows USB devices via WMI/CIM device enumeration and Windows Event Log
    (win32evtlog EvtSubscribe / ReadEventLog).
    """

    CHANNEL = 'Microsoft-Windows-Kernel-PnP/Device Management'

    def __init__(
        self,
        config: dict,
        enumerator: Optional[Callable[[], List[Dict[str, str]]]] = None,
    ):
        super().__init__(config)
        self._poll_interval = float(config.get('usb_poll_interval_seconds', config.get('polling_interval_seconds', 1.5)))
        self._seen_record_ids: set = set()
        self._last_record_number = 0
        self._enumerator = enumerator or enumerate_windows_usb_devices
        self._connected_devices: Dict[str, Dict[str, str]] = {}
        self._miss_counts: Dict[str, int] = {}
        self._last_event_ts: Dict[Tuple[str, str], datetime] = {}
        self._debounce_seconds = float(config.get('event_debounce_seconds', 15.0))
        self._miss_threshold = int(config.get('disconnect_miss_threshold', 2))
        self._baseline_loaded = False

    @property
    def name(self) -> str:
        return 'USBCollector'

    def initialize(self) -> bool:
        try:
            import win32evtlog  # noqa: F401
            logger.info(f"{self.name}: win32evtlog and CIM USB enumeration ready")
        except ImportError:
            logger.warning(f"{self.name}: win32evtlog unavailable — using CIM USB enumeration")
        return True

    def _bootstrap_connected_state(self) -> None:
        """Restore currently-connected USB devices from DB so restarts detect disconnects cleanly."""
        if self._baseline_loaded:
            return
        self._baseline_loaded = True
        try:
            from database_app.models import Device
            for dev in Device.objects.filter(device_type__in=['usb', 'usb_storage', 'pen_drive', 'external_hdd', 'usb_device']):
                meta = dev.metadata if isinstance(dev.metadata, dict) else {}
                if meta.get('connection_status') == 'connected':
                    self._connected_devices[dev.device_id] = {
                        'device_id': dev.device_id,
                        'device_name': meta.get('device_name') or dev.description or dev.device_id,
                        'manufacturer': meta.get('manufacturer', ''),
                        'serial_number': meta.get('serial_number', ''),
                        'hardware_id': meta.get('hardware_id', dev.device_id),
                        'vid': dev.vendor_id,
                        'pid': dev.product_id,
                        'device_type': dev.device_type,
                        'connected_at': meta.get('last_connected_at', ''),
                    }
        except Exception as exc:
            logger.debug(f"{self.name}: baseline state load skipped: {exc}")

    def poll_usb_snapshot(self, now: Optional[datetime] = None) -> Dict[str, int]:
        """Compare current enumerated USB devices against previous state; emit connect/disconnect events."""
        self._bootstrap_connected_state()
        ts = now or datetime.now(timezone.utc)
        current_list = self._enumerator()

        # If enumeration failed/timed out (None), NEVER falsely disconnect everything.
        if current_list is None:
            return {'connected': 0, 'disconnected': 0, 'active': len(self._connected_devices)}

        current_map = {d['device_id']: d for d in current_list if d.get('device_id')}

        connected_count = 0
        disconnected_count = 0

        # Detect newly connected devices (and reset miss counter for present ones)
        for dev_id, info in current_map.items():
            self._miss_counts.pop(dev_id, None)
            if dev_id not in self._connected_devices:
                last_conn = self._last_event_ts.get((dev_id, 'usb_connected'))
                if last_conn is not None and (ts - last_conn).total_seconds() < self._debounce_seconds:
                    # Keep tracked without spamming a duplicate connect event
                    info_copy = dict(info)
                    info_copy['connected_at'] = ts.isoformat()
                    self._connected_devices[dev_id] = info_copy
                    continue
                self._last_event_ts[(dev_id, 'usb_connected')] = ts

                record_ts = int(ts.timestamp() * 1000)
                info_copy = dict(info)
                info_copy['connected_at'] = ts.isoformat()
                self._connected_devices[dev_id] = info_copy

                desc_parts = [info.get('device_name') or 'USB Device']
                if info.get('manufacturer'):
                    desc_parts.append(f"by {info['manufacturer']}")
                if info.get('serial_number'):
                    desc_parts.append(f"(S/N: {info['serial_number']})")

                self._store_event(
                    event_timestamp=ts,
                    event_type='usb_connected',
                    source='windows/cim_usb',
                    device_id=dev_id,
                    vendor_id=info.get('vid', ''),
                    product_id=info.get('pid', ''),
                    description=' '.join(desc_parts)[:500],
                    source_record_id=f"winusb:{dev_id}:connect:{record_ts}",
                    metadata={
                        'device_name': info.get('device_name', ''),
                        'manufacturer': info.get('manufacturer', ''),
                        'serial_number': info.get('serial_number', ''),
                        'hardware_id': info.get('hardware_id', dev_id),
                        'device_type': info.get('device_type', 'usb_device'),
                        'connection_status': 'connected',
                        'connection_timestamp': ts.isoformat(),
                    },
                )
                connected_count += 1

        # Detect disconnected devices (require consecutive misses to suppress transient CIM glitches)
        missing_ids = [dev_id for dev_id in list(self._connected_devices.keys()) if dev_id not in current_map]
        for dev_id in missing_ids:
            misses = self._miss_counts.get(dev_id, 0) + 1
            self._miss_counts[dev_id] = misses
            if misses < self._miss_threshold:
                continue

            self._miss_counts.pop(dev_id, None)
            prev = self._connected_devices.pop(dev_id)

            last_disc = self._last_event_ts.get((dev_id, 'usb_disconnected'))
            if last_disc is not None and (ts - last_disc).total_seconds() < self._debounce_seconds:
                continue
            self._last_event_ts[(dev_id, 'usb_disconnected')] = ts

            record_ts = int(ts.timestamp() * 1000)
            duration_s = None
            if prev.get('connected_at'):
                try:
                    c_dt = datetime.fromisoformat(prev['connected_at'])
                    duration_s = round(max(0.0, (ts - c_dt).total_seconds()), 2)
                except Exception:
                    pass

            meta = {
                'device_name': prev.get('device_name', ''),
                'manufacturer': prev.get('manufacturer', ''),
                'serial_number': prev.get('serial_number', ''),
                'hardware_id': prev.get('hardware_id', dev_id),
                'device_type': prev.get('device_type', 'usb_device'),
                'connection_status': 'disconnected',
                'disconnection_timestamp': ts.isoformat(),
            }
            if duration_s is not None:
                meta['connection_duration_seconds'] = duration_s

            self._store_event(
                event_timestamp=ts,
                event_type='usb_disconnected',
                source='windows/cim_usb',
                device_id=dev_id,
                vendor_id=prev.get('vid', ''),
                product_id=prev.get('pid', ''),
                description=f"{prev.get('device_name') or dev_id} disconnected",
                source_record_id=f"winusb:{dev_id}:disconnect:{record_ts}",
                metadata=meta,
            )
            disconnected_count += 1

        return {'connected': connected_count, 'disconnected': disconnected_count, 'active': len(current_map)}

    def _collect_loop(self):
        """
        Monitor USB devices continuously via CIM snapshot polling + optional EvtSubscribe.
        """
        sub = None
        evt_mod = None
        try:
            import win32evtlog
            evt_mod = win32evtlog
            if hasattr(win32evtlog, 'EvtSubscribe'):
                query = '*[System[(EventID=400 or EventID=410 or EventID=420 or EventID=430 or EventID=440)]]'

                def _on_event(action, context, event_handle):
                    if action == win32evtlog.EvtSubscribeActionDeliver:
                        try:
                            xml_str = win32evtlog.EvtRender(event_handle, win32evtlog.EvtRenderEventXml)
                            self._process_evt_xml(xml_str)
                        except Exception as exc:
                            logger.debug(f"{self.name}: EvtRender note: {exc}")
                    return 0

                sub = win32evtlog.EvtSubscribe(
                    self.CHANNEL,
                    win32evtlog.EvtSubscribeToFutureEvents,
                    None,
                    _on_event,
                    None,
                    query,
                )
        except Exception as exc:
            logger.info(f"{self.name}: EvtSubscribe unavailable ({exc}); relying on CIM USB polling")

        try:
            while self._running:
                try:
                    self.poll_usb_snapshot()
                except Exception as exc:
                    self.report_error(f"USB snapshot poll error: {exc}", exc)
                time.sleep(self._poll_interval)
        finally:
            if sub is not None and evt_mod is not None:
                try:
                    evt_mod.EvtClose(sub)
                except Exception:
                    pass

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
        serial = _extract_serial_from_pnp_id(device_id_str)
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
            metadata={
                'event_id': event_id,
                'record_number': record_id,
                'serial_number': serial,
                'hardware_id': device_id_str,
                'raw_data': data_items[:10],
            },
        )

    def _read_new_events(self, win32evtlog, win32con):
        """Read new events from PnP channel since last check."""
        try:
            handle = win32evtlog.OpenEventLog(None, self.CHANNEL)
        except Exception as e:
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
                source = getattr(event, 'SourceName', '')
                if 'PnP' not in source and 'PnPDevice' not in source and 'DriverFrameworks' not in source:
                    if event_id not in {7036, 7045, 10400, 10401}:
                        continue
                self._process_event(event, event_id)
                new_count += 1
                if new_count >= 100:
                    break
            if new_count:
                logger.debug(f"{self.name}: processed {new_count} new USB events")
        finally:
            win32evtlog.CloseEventLog(handle)

    def _process_event(self, event, event_id: int):
        """Convert win32 event record to forensic Event model entry."""
        try:
            time_gen = event.TimeGenerated
            if hasattr(time_gen, 'timestamp'):
                ts = datetime.fromtimestamp(time_gen.timestamp(), tz=timezone.utc)
            else:
                ts = datetime.now(timezone.utc)

            strings = list(event.StringInserts or [])
            raw_description = ' | '.join(str(s) for s in strings if s)
            source_name = getattr(event, 'SourceName', 'Unknown')
            computer = getattr(event, 'ComputerName', 'localhost')
            record_number = getattr(event, 'RecordNumber', 0)
            source_record_id = f"{source_name}#{record_number}"

            if event_id in USB_DISCONNECT_IDS:
                evt_type = 'usb_disconnected'
            else:
                evt_type = 'usb_connected'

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
                    'serial_number': _extract_serial_from_pnp_id(device_id_str),
                    'hardware_id': device_id_str,
                    'raw_strings': strings[:10],
                },
            )
        except Exception as exc:
            self.report_error(f"Failed to process event record: {exc}", exc)

    def _store_event(
        self,
        event_timestamp,
        event_type,
        source,
        device_id,
        vendor_id,
        product_id,
        description,
        source_record_id,
        metadata,
    ):
        """Persist Device, DeviceIdentifier, Event (via ingest_event), and policy SecurityAlert."""
        import os
        import django
        os.environ.setdefault('DJANGO_SETTINGS_MODULE', 'forensics_core.settings')
        try:
            django.setup()
        except Exception:
            pass

        from database_app.models import Device, DeviceIdentifier, SecurityAlert
        from forensics_core.ingest import ingest_event

        meta_in = dict(metadata or {})
        dev_type = meta_in.get('device_type') or 'usb'
        serial = str(meta_in.get('serial_number') or _extract_serial_from_pnp_id(device_id)).strip()

        device = None
        is_new_device = False
        try:
            device, is_new_device = Device.objects.get_or_create(
                device_id=device_id,
                defaults={
                    'device_type': dev_type,
                    'vendor_id': vendor_id,
                    'product_id': product_id,
                    'description': meta_in.get('device_name') or description,
                },
            )
            dev_meta = dict(device.metadata) if isinstance(device.metadata, dict) else {}
            if meta_in.get('device_name'):
                dev_meta['device_name'] = meta_in['device_name']
            if meta_in.get('manufacturer'):
                dev_meta['manufacturer'] = meta_in['manufacturer']
            if meta_in.get('hardware_id'):
                dev_meta['hardware_id'] = meta_in['hardware_id']
            if serial:
                dev_meta['serial_number'] = serial

            if event_type == 'usb_connected':
                dev_meta['connection_status'] = 'connected'
                dev_meta['last_connected_at'] = event_timestamp.isoformat()
                dev_meta['connect_count'] = int(dev_meta.get('connect_count', 0)) + 1
            elif event_type == 'usb_disconnected':
                dev_meta['connection_status'] = 'disconnected'
                dev_meta['last_disconnected_at'] = event_timestamp.isoformat()

            classification, reasons, severity = evaluate_usb_policy(
                device, event_type, event_timestamp, is_new_device=is_new_device
            )
            dev_meta['classification'] = classification
            dev_meta['policy_reasons'] = reasons

            if vendor_id and not device.vendor_id:
                device.vendor_id = vendor_id
            if product_id and not device.product_id:
                device.product_id = product_id
            if dev_type and device.device_type == 'usb' and dev_type != 'usb':
                device.device_type = dev_type
            device.metadata = dev_meta
            device.last_seen = event_timestamp
            device.save()

            if serial:
                DeviceIdentifier.objects.update_or_create(
                    device=device,
                    kind='usb_serial',
                    value=serial,
                    defaults={'last_seen': event_timestamp},
                )
        except Exception as exc:
            logger.debug(f"{self.name}: Device update note: {exc}")
            classification, reasons, severity = ('Unknown Device', [], 'low')

        meta_in['classification'] = classification
        meta_in['policy_reasons'] = reasons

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
                'metadata': meta_in,
            }
            ev, created = ingest_event(raw, device=device)
            if created:
                self._increment_events()
                if classification in ('Unauthorized Device', 'Suspicious Activity') or (
                    classification == 'Unknown Device' and is_new_device
                ):
                    SecurityAlert.objects.create(
                        alert_type='USB_POLICY_ALERT',
                        detector='USBPolicyMonitor',
                        severity=severity,
                        reason='; '.join(reasons) or f"{classification} USB event detected",
                        affected_asset=device_id,
                        metrics={
                            'classification': classification,
                            'vendor_id': vendor_id,
                            'product_id': product_id,
                            'serial_number': serial,
                            'event_type': event_type,
                        },
                        linked_event_ids=[ev.event_id],
                        status='UNDER_REVIEW',
                    )
        except Exception as exc:
            self.report_error(f"Failed to store event: {exc}", exc)
