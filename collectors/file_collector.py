"""
collectors/file_collector.py -- Watches test_data/watched_downloads/ for file activity.
Uses watchdog for filesystem event detection.

Improvements in this version:
  - Magic-byte file type detection (PDF, APK/ZIP, ELF, PE, generic ZIP)
  - Extension/signature mismatch logged as a warning
  - PDF events (pdf_observed event type alias -> file_download_observed with subtype)
  - xattr origin metadata on Linux (user.xdg.origin.url / user.xdg.referrer.url)
    or Zone.Identifier ADS on Windows (best-effort, never fails hard)
  - Every stable file acquired into the evidence vault
  - Hash deduplication: reuses existing EvidenceFile, still creates a new Event
  - Uses centralized ingest_event() service
"""
import hashlib
import logging
import os
import re
import shutil
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, List, Optional, Tuple

from watchdog.events import FileSystemEventHandler
from watchdog.observers import Observer

from collectors.base_collector import BaseCollector

logger = logging.getLogger('collectors')

TEMP_EXTENSIONS = {'.crdownload', '.part', '.tmp', '.download', '.partial'}
APK_EXTENSION = '.apk'
PDF_EXTENSION = '.pdf'

# Magic byte signatures (offset, bytes)
_MAGIC = {
    b'%PDF': 'pdf',
    b'PK\x03\x04': 'zip',   # ZIP / APK / EPUB
    b'\x7fELF': 'elf',
    b'MZ': 'pe',             # Windows PE
}

_DEFAULT_ANDROID_WATCH_PATHS = ['/sdcard/Download', '/storage/emulated/0/Download']
_MS_FIELD_RE = re.compile(
    r'(?:^|,\s*)(_data|_display_name|_size|date_added|date_modified|mime_type|is_trashed)='
)


def _load_android_source_config() -> dict:
    """Read collection_rules.file_monitoring.android_source from config/settings.yaml."""
    cfg_path = Path(__file__).resolve().parent.parent / 'config' / 'settings.yaml'
    if not cfg_path.exists():
        return {}
    try:
        import yaml
        with open(cfg_path, 'r', encoding='utf-8') as f:
            data = yaml.safe_load(f) or {}
        return ((data.get('collection_rules') or {}).get('file_monitoring') or {}).get('android_source') or {}
    except Exception:
        return {}


def discover_adb_path(configured_path: Optional[str] = None) -> Optional[str]:
    """Discover adb executable from config, ADB_PATH env, PATH, or Android SDK platform-tools."""
    candidates = [
        configured_path,
        os.environ.get('ADB_PATH'),
        shutil.which('adb'),
        str(Path.home() / 'AppData' / 'Local' / 'Android' / 'Sdk' / 'platform-tools' / 'adb.exe'),
        r'C:\platform-tools\adb.exe',
        '/usr/bin/adb',
    ]
    for cand in candidates:
        if cand and Path(cand).exists():
            return str(cand)
    return None


def _run_adb(adb_path: Optional[str], args: List[str], timeout: int = 15) -> Tuple[int, str, str]:
    """Run an ADB command capturing raw bytes and decoding safely as UTF-8 (errors='replace')."""
    if not adb_path:
        return 127, '', 'adb executable not found'
    try:
        proc = subprocess.run(
            [adb_path, *args],
            capture_output=True,
            text=False,
            timeout=timeout,
        )
        stdout = (proc.stdout or b'').decode('utf-8', errors='replace')
        stderr = (proc.stderr or b'').decode('utf-8', errors='replace')
        return int(proc.returncode), stdout, stderr
    except subprocess.TimeoutExpired:
        return 124, '', 'adb command timed out'
    except Exception as exc:
        return 1, '', str(exc)


def _parse_adb_devices(output: str) -> List[Tuple[str, str]]:
    """Parse `adb devices` stdout into list of (serial, state)."""
    devices: List[Tuple[str, str]] = []
    for raw in (output or '').splitlines():
        line = raw.strip()
        if not line or line.startswith('List of devices') or line.startswith('*'):
            continue
        parts = line.split()
        if len(parts) >= 2:
            devices.append((parts[0], parts[1]))
    return devices


def _path_in_watch_scope(path_str: str, watch_paths: List[str]) -> bool:
    p_low = (path_str or '').replace('\\', '/').lower()
    for wp in watch_paths:
        w = (wp or '').rstrip('/').lower()
        if w and (p_low.startswith(w + '/') or p_low == w):
            return True
    return False


def _parse_mediastore_rows(output: str, watch_paths: List[str]) -> Dict[str, dict]:
    """Parse `adb shell content query` MediaStore output into {path: metadata}."""
    items: Dict[str, dict] = {}
    for raw in (output or '').splitlines():
        line = raw.strip()
        if not line.startswith('Row:'):
            continue
        # Strip "Row: N " prefix
        _, _, body = line.partition(' ')
        if body and body.split(' ', 1)[0].isdigit():
            body = body.split(' ', 1)[1] if ' ' in body else ''
        matches = list(_MS_FIELD_RE.finditer(body))
        if not matches:
            continue
        row: Dict[str, str] = {}
        for i, m in enumerate(matches):
            key = m.group(1)
            val_start = m.end()
            val_end = matches[i + 1].start() if i + 1 < len(matches) else len(body)
            row[key] = body[val_start:val_end].strip()

        fpath = row.get('_data', '')
        if not fpath or fpath == 'NULL' or not _path_in_watch_scope(fpath, watch_paths):
            continue
        name = row.get('_display_name', '')
        if not name or name == 'NULL':
            name = Path(fpath).name
        if Path(name).suffix.lower() in TEMP_EXTENSIONS:
            continue
        try:
            fsize = int(row.get('_size') or 0)
        except ValueError:
            fsize = 0
        is_trashed = row.get('is_trashed', '0') == '1'
        if is_trashed:
            continue
        items[fpath] = {
            'file_path': fpath,
            'filename': name,
            'file_size': fsize,
            'mime_type': '' if row.get('mime_type') == 'NULL' else row.get('mime_type', ''),
            'date_added': '' if row.get('date_added') == 'NULL' else row.get('date_added', ''),
            'date_modified': '' if row.get('date_modified') == 'NULL' else row.get('date_modified', ''),
            'extension': Path(name).suffix.lower(),
            'sha256': '',
        }
    return items


def compute_sha256(filepath: str) -> Optional[str]:
    """Compute SHA-256 hash of a file. Returns None on error."""
    try:
        h = hashlib.sha256()
        with open(filepath, 'rb') as f:
            for chunk in iter(lambda: f.read(65536), b''):
                h.update(chunk)
        return h.hexdigest()
    except Exception as exc:
        logger.warning(f"SHA-256 failed for {filepath}: {exc}")
        return None


def wait_for_stability(filepath: str, wait_secs: float = 2.0, max_wait: float = 30.0) -> bool:
    """Wait until file size stops changing. Returns True when stable."""
    start = time.monotonic()
    prev_size = -1
    stable_count = 0
    while time.monotonic() - start < max_wait:
        try:
            size = os.path.getsize(filepath)
        except OSError:
            return False
        if size == prev_size:
            stable_count += 1
            if stable_count >= 2:
                return True
        else:
            stable_count = 0
        prev_size = size
        time.sleep(wait_secs / 2)
    return True


def detect_file_type(filepath: str) -> dict:
    """
    Detect file type using magic bytes.
    Returns dict with keys:
      detected_type: 'pdf' | 'apk' | 'zip' | 'elf' | 'pe' | 'unknown'
      signature_match: True/False
      extension: lowercased extension
      mismatch: True if extension doesn't match detected type
      mismatch_detail: human-readable description of the mismatch
    """
    path = Path(filepath)
    ext = path.suffix.lower()
    detected = 'unknown'
    signature_match = False

    try:
        with open(filepath, 'rb') as f:
            header = f.read(512)
        for magic, type_name in _MAGIC.items():
            if header.startswith(magic):
                detected = type_name
                signature_match = True
                break
        # Distinguish APK (ZIP + AndroidManifest.xml) from plain ZIP
        if detected == 'zip':
            # Minimal check: look for AndroidManifest in the first 4 KB
            try:
                with open(filepath, 'rb') as f:
                    chunk = f.read(4096)
                if b'AndroidManifest' in chunk or b'classes.dex' in chunk:
                    detected = 'apk'
            except Exception:
                pass
    except Exception as exc:
        logger.warning(f"detect_file_type: cannot read {filepath}: {exc}")

    # Extension vs magic mapping
    ext_expected = {
        '.pdf': 'pdf', '.apk': 'apk', '.zip': 'zip',
        '.elf': 'elf', '.exe': 'pe', '.dll': 'pe',
    }
    expected_from_ext = ext_expected.get(ext, '')
    mismatch = bool(expected_from_ext and detected != 'unknown' and detected != expected_from_ext)
    mismatch_detail = ''
    if mismatch:
        mismatch_detail = (
            f"Extension {ext!r} suggests {expected_from_ext!r} "
            f"but magic bytes indicate {detected!r}"
        )

    return {
        'detected_type': detected,
        'signature_match': signature_match,
        'extension': ext,
        'mismatch': mismatch,
        'mismatch_detail': mismatch_detail,
    }


def get_origin_metadata(filepath: str) -> dict:
    """
    Attempt to retrieve download-origin metadata.

    Windows: Zone.Identifier ADS (NTFS alternate data stream).
    Linux:   user.xdg.origin.url / user.xdg.referrer.url xattrs.
    Returns dict (may be empty if unavailable).
    """
    result = {}
    try:
        if sys.platform == 'win32':
            ads_path = filepath + ':Zone.Identifier'
            if os.path.exists(ads_path):
                with open(ads_path, 'r', encoding='utf-8', errors='replace') as f:
                    for line in f:
                        line = line.strip()
                        if '=' in line:
                            k, _, v = line.partition('=')
                            result[f'zone_{k.strip()}'] = v.strip()
        else:
            # Linux xattrs
            try:
                import xattr  # type: ignore[import]
                x = xattr.xattr(filepath)
                for attr_name in ('user.xdg.origin.url', 'user.xdg.referrer.url'):
                    try:
                        result[attr_name] = x[attr_name].decode('utf-8', errors='replace')
                    except (KeyError, Exception):
                        pass
            except ImportError:
                # xattr not available; try os.getxattr (Linux only)
                if hasattr(os, 'getxattr'):
                    for attr_name in ('user.xdg.origin.url', 'user.xdg.referrer.url'):
                        try:
                            val = os.getxattr(filepath, attr_name)
                            result[attr_name] = val.decode('utf-8', errors='replace')
                        except (OSError, AttributeError):
                            pass
    except Exception as exc:
        logger.debug(f"get_origin_metadata: {filepath}: {exc}")
    return result


class _ForensicEventHandler(FileSystemEventHandler):
    """Watchdog event handler -- dispatches events to the FileCollector."""

    def __init__(self, collector: 'FileCollector'):
        super().__init__()
        self._collector = collector

    def on_created(self, event):
        if not event.is_directory:
            self._collector._handle_file_event('file_created', event.src_path)

    def on_modified(self, event):
        if not event.is_directory:
            self._collector._handle_file_event('file_modified', event.src_path)

    def on_moved(self, event):
        if not event.is_directory:
            self._collector._handle_file_event('file_moved', event.dest_path, src_path=event.src_path)

    def on_deleted(self, event):
        if not event.is_directory:
            self._collector._handle_file_deleted(event.src_path)


class FileCollector(BaseCollector):
    """
    Monitors test_data/watched_downloads/ for file system events.
    Records SHA-256, metadata, and acquires files into the evidence vault.
    Never executes downloaded files.
    """

    def __init__(self, config: dict):
        super().__init__(config)
        project_root = Path(config.get('project_root') or Path(__file__).resolve().parent.parent)
        self._watch_dir = project_root / 'test_data' / 'watched_downloads'
        self._stability_wait = config.get('stability_wait_seconds', 2.0)
        self._observer: Optional[Observer] = None
        self._processed: set = set()
        self._preexisting: set = set()
        self._started_at: Optional[datetime] = None

        android_cfg = _load_android_source_config()
        if 'android_source_enabled' in config:
            self._android_enabled = bool(config['android_source_enabled'])
        else:
            self._android_enabled = bool(android_cfg.get('enabled', True))
        self._adb_path = discover_adb_path(config.get('adb_path') or android_cfg.get('adb_path'))
        self._android_watch_paths: List[str] = list(
            config.get('android_watch_paths') or android_cfg.get('watch_paths') or _DEFAULT_ANDROID_WATCH_PATHS
        )
        self._android_poll_seconds = float(
            config.get('android_poll_seconds') or android_cfg.get('poll_seconds') or 10.0
        )
        self._android_hash_max_bytes = int(
            (config.get('android_hash_max_mb') or android_cfg.get('hash_max_mb') or 100) * 1024 * 1024
        )
        self._android_inventory: Dict[str, Dict[str, dict]] = {}
        self._android_runner = config.get('adb_runner') or _run_adb

    @property
    def name(self) -> str:
        return 'FileCollector'

    def initialize(self) -> bool:
        if not self._watch_dir.exists():
            try:
                self._watch_dir.mkdir(parents=True, exist_ok=True)
                logger.info(f"{self.name}: created watch directory {self._watch_dir}")
            except Exception as exc:
                self.report_error(f"Cannot create watch directory: {exc}", exc)
                return False
        logger.info(
            f"{self.name}: watching {self._watch_dir} "
            f"(android_wireless={self._android_enabled}, adb={self._adb_path or 'not found'})"
        )
        if self._android_enabled and not self._adb_path:
            logger.warning(
                f"{self.name}: ADB executable not found. Set ADB_PATH in .env or install Android SDK platform-tools."
            )
        return True

    def _collect_loop(self):
        """Start watchdog observer and optionally poll wireless ADB Android devices until stopped."""
        self._started_at = datetime.now(timezone.utc)
        try:
            self._preexisting = {
                str(p.resolve()) for p in self._watch_dir.iterdir() if p.is_file()
            }
        except OSError:
            self._preexisting = set()
        handler = _ForensicEventHandler(self)
        self._observer = Observer()
        self._observer.schedule(handler, str(self._watch_dir), recursive=False)
        self._observer.start()
        logger.info(f"{self.name}: watchdog observer started")
        last_adb_poll = 0.0
        try:
            while self._running:
                if self._android_enabled and (time.monotonic() - last_adb_poll) >= self._android_poll_seconds:
                    last_adb_poll = time.monotonic()
                    try:
                        self.poll_android_files_once()
                    except Exception as exc:
                        logger.warning(f"{self.name}: wireless ADB poll error: {exc}")
                time.sleep(1)
        finally:
            self._observer.stop()
            self._observer.join()
            logger.info(f"{self.name}: watchdog observer stopped")

    def _compute_device_sha256(self, serial: str, fpath: str, fsize: int) -> str:
        """Compute SHA-256 on the Android device via sha256sum (read-only, no file pull)."""
        if fsize > self._android_hash_max_bytes:
            return ''
        safe_path = fpath.replace("'", "'\\''")
        rc, out, _ = self._android_runner(self._adb_path, ['-s', serial, 'shell', f"sha256sum '{safe_path}'"], timeout=20)
        if rc == 0 and out:
            token = out.strip().split()[0]
            if len(token) == 64 and all(c in '0123456789abcdefABCDEF' for c in token):
                return token.lower()
        return ''

    def _resolve_android_device(self, serial: str):
        """Return (Device, stable_id) keyed on ro.serialno / android_id / wireless serial."""
        from database_app.models import Device, DeviceIdentifier

        def _prop(name: str) -> str:
            rc, out, _ = self._android_runner(self._adb_path, ['-s', serial, 'shell', 'getprop', name], timeout=8)
            return out.strip() if rc == 0 and out else ''

        manufacturer = _prop('ro.product.manufacturer')
        model = _prop('ro.product.model')
        android_ver = _prop('ro.build.version.release')
        stable = _prop('ro.serialno')
        if not stable or stable.lower() == 'unknown':
            rc, out, _ = self._android_runner(
                self._adb_path, ['-s', serial, 'shell', 'settings', 'get', 'secure', 'android_id'], timeout=8
            )
            aid = (out or '').strip() if rc == 0 else ''
            stable = aid if aid and aid.lower() != 'null' else serial

        dev_id = f"adb:{stable}"
        desc = f"{manufacturer} {model}".strip() or f"Android device ({serial})"
        device, _ = Device.objects.get_or_create(
            device_id=dev_id,
            defaults={
                'device_type': 'android_device',
                'description': desc,
                'metadata': {
                    'manufacturer': manufacturer,
                    'model': model,
                    'android_version': android_ver,
                    'last_serial': serial,
                },
            },
        )
        now_utc = datetime.now(timezone.utc)
        DeviceIdentifier.objects.update_or_create(
            device=device,
            kind='adb_serial',
            value=serial,
            defaults={'last_seen': now_utc},
            create_defaults={'first_seen': now_utc, 'last_seen': now_utc},
        )
        return device, stable

    def _list_android_files(self, serial: str) -> Dict[str, dict]:
        """Read-only inventory of watch_paths via MediaStore with `ls -1` fallback."""
        rc, out, err = self._android_runner(
            self._adb_path,
            [
                '-s', serial, 'shell', 'content', 'query',
                '--uri', 'content://media/external/file',
                '--projection', '_data:_display_name:_size:date_added:date_modified:mime_type:is_trashed',
            ],
            timeout=20,
        )
        if rc == 0 and out:
            parsed = _parse_mediastore_rows(out, self._android_watch_paths)
            if parsed:
                return parsed

        # Fallback: direct directory listing of watch_paths
        items: Dict[str, dict] = {}
        for wp in self._android_watch_paths:
            safe_wp = wp.rstrip('/').replace("'", "'\\''")
            rc2, out2, _ = self._android_runner(
                self._adb_path, ['-s', serial, 'shell', f"ls -1p '{safe_wp}'"], timeout=15
            )
            if rc2 != 0 or not out2:
                continue
            for raw in out2.splitlines():
                name = raw.strip()
                if not name or name.endswith('/'):
                    continue
                if Path(name).suffix.lower() in TEMP_EXTENSIONS:
                    continue
                fpath = f"{wp.rstrip('/')}/{name}"
                items[fpath] = {
                    'file_path': fpath,
                    'filename': name,
                    'file_size': 0,
                    'mime_type': '',
                    'date_added': '',
                    'date_modified': '',
                    'extension': Path(name).suffix.lower(),
                    'sha256': '',
                }
        return items

    def poll_android_files_once(self) -> Dict[str, int]:
        """Poll all ADB-connected Android phones (read-only) and ingest new/deleted file events."""
        stats = {'devices': 0, 'added': 0, 'deleted': 0}
        if not self._adb_path:
            return stats

        rc, out, err = self._android_runner(self._adb_path, ['devices'], timeout=10)
        if rc != 0:
            logger.warning(f"{self.name}: adb devices failed ({rc}): {err.strip()[:200]}")
            return stats

        candidates = _parse_adb_devices(out)
        if not candidates:
            logger.debug(f"{self.name}: no ADB wireless devices connected")
            return stats

        from forensics_core.ingest import ingest_event

        for serial, state in candidates:
            if state == 'unauthorized':
                logger.warning(f"{self.name}: ADB device {serial} is unauthorized — approve USB/Wireless debugging on phone")
                continue
            if state == 'offline':
                logger.warning(f"{self.name}: ADB device {serial} is offline")
                continue
            if state != 'device':
                continue

            stats['devices'] += 1
            device, stable = self._resolve_android_device(serial)
            current = self._list_android_files(serial)
            prev = self._android_inventory.get(stable)

            # First poll establishes the baseline without flooding historical files
            if prev is None:
                self._android_inventory[stable] = current
                logger.info(
                    f"{self.name}: baseline indexed {len(current)} file(s) on {device.description} ({serial})"
                )
                continue

            obs_time = datetime.now(timezone.utc)
            # Newly added/downloaded files
            for fpath, info in current.items():
                if fpath not in prev:
                    sha = self._compute_device_sha256(serial, fpath, int(info.get('file_size') or 0))
                    info['sha256'] = sha
                    raw = {
                        'event_timestamp': obs_time,
                        'event_type': 'file_download_observed',
                        'source': 'android_adb',
                        'description': f"file_download_observed: {info['filename']} ({device.description})",
                        'source_record_id': f"adb:{stable}:{fpath}:added:{int(obs_time.timestamp())}",
                        'collector_name': self.name,
                        'metadata': {
                            **info,
                            'device_serial': serial,
                            'acquisition_method': 'adb_readonly',
                            'confidence': 'OBSERVED',
                        },
                    }
                    _, created = ingest_event(raw, device=device)
                    if created:
                        self._increment_events()
                        stats['added'] += 1
                else:
                    # Carry forward previously computed SHA-256 so deletions retain it
                    if not info.get('sha256') and prev[fpath].get('sha256'):
                        info['sha256'] = prev[fpath]['sha256']

            # Missing/deleted files (inferred from absence vs previous inventory)
            for fpath, old_info in prev.items():
                if fpath not in current:
                    raw = {
                        'event_timestamp': obs_time,
                        'event_type': 'file_deleted',
                        'source': 'android_adb',
                        'description': f"file_deleted: {old_info['filename']} ({device.description})",
                        'source_record_id': f"adb:{stable}:{fpath}:deleted:{int(obs_time.timestamp())}",
                        'collector_name': self.name,
                        'metadata': {
                            **old_info,
                            'device_serial': serial,
                            'acquisition_method': 'adb_readonly',
                            'confidence': 'INFERRED',
                        },
                    }
                    _, created = ingest_event(raw, device=device)
                    if created:
                        self._increment_events()
                        stats['deleted'] += 1

            self._android_inventory[stable] = current

        return stats

    def stop(self):
        super().stop()
        if self._observer and self._observer.is_alive():
            self._observer.stop()
            self._observer.join()

    def _handle_file_event(self, event_type: str, filepath: str, src_path: Optional[str] = None):
        """Process a watchdog file system event."""
        path = Path(filepath)
        suffix = path.suffix.lower()

        # Ignore initial scan artifacts for pre-existing files untouched since start
        try:
            resolved = str(path.resolve())
        except Exception:
            resolved = filepath
        if event_type == 'file_created' and resolved in self._preexisting:
            logger.debug(f"{self.name}: ignoring pre-existing file {path.name}")
            return

        # Skip temp/partial download files
        if suffix in TEMP_EXTENSIONS:
            logger.debug(f"{self.name}: skipping temp file {path.name}")
            return

        # Wait for file to stabilize
        wait_for_stability(filepath, self._stability_wait)

        # Avoid reprocessing same path within seconds (in-process dedup)
        key = f"{event_type}:{filepath}"
        if key in self._processed:
            return
        self._processed.add(key)
        if len(self._processed) > 100:
            self._processed = set(list(self._processed)[-50:])

        # Magic-byte detection
        type_info = detect_file_type(filepath)

        # Warn on extension/signature mismatch
        if type_info['mismatch']:
            logger.warning(
                f"{self.name}: TYPE MISMATCH for {path.name}: {type_info['mismatch_detail']}"
            )

        # Determine event type
        detected = type_info['detected_type']
        if detected == 'apk' or suffix == APK_EXTENSION:
            final_event_type = 'apk_file_observed'
        elif detected == 'pdf' or suffix == PDF_EXTENSION:
            final_event_type = 'file_download_observed'  # PDFs are file downloads
        elif event_type == 'file_created':
            final_event_type = 'file_download_observed'
        else:
            final_event_type = event_type

        # Compute hash
        sha256 = compute_sha256(filepath)

        # Observation timestamp (UTC) and file mtime
        obs_time = datetime.now(timezone.utc)
        try:
            stat = path.stat()
            file_size = stat.st_size
            mtime = datetime.fromtimestamp(stat.st_mtime, tz=timezone.utc)
        except Exception:
            file_size = 0
            mtime = None

        # Origin metadata
        origin = get_origin_metadata(filepath)

        self._store_event(
            event_type=final_event_type,
            filepath=filepath,
            filename=path.name,
            extension=suffix,
            file_size=file_size,
            sha256=sha256,
            mtime=mtime,
            obs_time=obs_time,
            src_path=src_path,
            type_info=type_info,
            origin=origin,
        )

    def _handle_file_deleted(self, filepath: str):
        """Record a file_deleted event without trying to read the deleted file."""
        import socket
        import os as _os
        import django
        _os.environ.setdefault('DJANGO_SETTINGS_MODULE', 'forensics_core.settings')
        try:
            django.setup()
        except Exception:
            pass

        path = Path(filepath)
        filename = path.name
        suffix = path.suffix.lower()
        if suffix in TEMP_EXTENSIONS:
            return
        try:
            resolved = str(path.resolve())
        except Exception:
            resolved = filepath
        self._preexisting.discard(resolved)

        obs_time = datetime.now(timezone.utc)
        last_sha256 = ''
        evidence = None
        device = None

        from database_app.models import Device, Event, EvidenceFile
        from forensics_core.ingest import ingest_event

        try:
            prev_ev = (
                Event.objects.filter(
                    event_type__in=['file_download_observed', 'file_created', 'file_modified', 'file_moved', 'apk_file_observed']
                )
                .filter(metadata__filename=filename)
                .select_related('evidence')
                .order_by('-event_timestamp', '-id')
                .first()
            )
            if prev_ev:
                meta = prev_ev.metadata if isinstance(prev_ev.metadata, dict) else {}
                last_sha256 = str(meta.get('sha256') or '')
                evidence = prev_ev.evidence
            if not last_sha256:
                prev_evf = (
                    EvidenceFile.objects.filter(file_path=filepath).order_by('-acquisition_timestamp', '-id').first()
                    or EvidenceFile.objects.filter(original_filename=filename).order_by('-acquisition_timestamp', '-id').first()
                )
                if prev_evf:
                    last_sha256 = str(prev_evf.sha256_hash or '')
                    evidence = evidence or prev_evf
        except Exception as exc:
            logger.debug(f"{self.name}: prior hash lookup failed for {filename}: {exc}")

        try:
            hostname = socket.gethostname()
            device, _ = Device.objects.get_or_create(
                device_id=f"host:{hostname}",
                defaults={'device_type': 'host', 'description': f"Local host {hostname}"},
            )
        except Exception:
            device = None

        raw = {
            'event_timestamp': obs_time,
            'event_type': 'file_deleted',
            'source': f"watchdog:{self._watch_dir}",
            'description': f"file_deleted: {filename}",
            'source_record_id': f"file_deleted:{resolved}:{int(obs_time.timestamp())}",
            'collector_name': self.name,
            'metadata': {
                'filename': filename,
                'file_path': filepath,
                'extension': suffix,
                'sha256': last_sha256,
            },
        }
        try:
            _, created = ingest_event(raw, evidence=evidence, device=device)
            if created:
                self._increment_events()
                logger.info(f"{self.name}: recorded file_deleted for {filename}")
        except Exception as exc:
            self.report_error(f"Failed to store file_deleted event: {exc}", exc)

    def _store_event(self, event_type, filepath, filename, extension, file_size,
                     sha256, mtime, obs_time=None, src_path=None, type_info=None, origin=None):
        """Persist event and evidence record to DB."""
        import django
        import os as _os
        _os.environ.setdefault('DJANGO_SETTINGS_MODULE', 'forensics_core.settings')
        try:
            django.setup()
        except Exception:
            pass

        from forensics_core.ingest import ingest_event
        from processing.deduplicator import find_duplicate_evidence

        # Evidence vault: reuse existing EvidenceFile if hash matches,
        # but always create a new Event so the observation isn't lost.
        evidence = None
        if sha256:
            existing_evidence = find_duplicate_evidence(sha256)
            if existing_evidence:
                evidence = existing_evidence
                logger.debug(
                    f"{self.name}: reusing evidence {evidence.evidence_id} for {filename}"
                )
            else:
                # Acquire into vault
                try:
                    from evidence.vault import acquire
                    evidence = acquire(
                        source_path=filepath,
                        collector_name=self.name,
                        source_description=f"Monitored folder: {self._watch_dir}",
                        evidence_type='apk' if extension == APK_EXTENSION else (
                            'pdf' if extension == PDF_EXTENSION else 'file'
                        ),
                        actor=self.name,
                    )
                except Exception as exc:
                    logger.warning(f"{self.name}: vault acquire failed for {filename}: {exc}")
                    # Create minimal EvidenceFile as fallback
                    try:
                        from django.utils import timezone as dj_tz
                        from database_app.models import EvidenceFile
                        evidence = EvidenceFile.objects.create(
                            original_filename=filename,
                            file_path=filepath,
                            evidence_type='apk' if extension == APK_EXTENSION else 'file',
                            sha256_hash=sha256 or '',
                            file_size=file_size,
                            acquisition_timestamp=dj_tz.now(),
                            source_description=f"Monitored folder: {self._watch_dir}",
                            acquisition_method='watchdog_observer',
                            collector_name=self.name,
                        )
                    except Exception as exc2:
                        logger.warning(f"{self.name}: EvidenceFile create failed: {exc2}")

        source_record_id = f"file:{sha256 or filepath}"

        device = None
        try:
            import socket
            from database_app.models import Device
            hostname = socket.gethostname()
            device, _ = Device.objects.get_or_create(
                device_id=f"host:{hostname}",
                defaults={'device_type': 'host', 'description': f"Local host {hostname}"},
            )
        except Exception:
            device = None

        raw = {
            'event_timestamp': obs_time or datetime.now(timezone.utc),
            'event_type': event_type,
            'source': f"watchdog:{self._watch_dir}",
            'description': f"{event_type}: {filename} ({file_size} bytes)",
            'source_record_id': source_record_id,
            'collector_name': self.name,
            'metadata': {
                'filename': filename,
                'extension': extension,
                'file_size': file_size,
                'file_mtime': mtime.isoformat() if mtime else None,
                'sha256': sha256,
                'src_path': src_path,
                'detected_type': (type_info or {}).get('detected_type', 'unknown'),
                'type_mismatch': (type_info or {}).get('mismatch', False),
                'type_mismatch_detail': (type_info or {}).get('mismatch_detail', ''),
                'origin': origin or {},
            },
        }

        try:
            event, created = ingest_event(raw, evidence=evidence, device=device)
            if created:
                self._increment_events()
                logger.info(f"{self.name}: recorded {event_type} for {filename}")
            else:
                logger.debug(f"{self.name}: burst duplicate for {filename}, not re-recorded")
        except Exception as exc:
            self.report_error(f"Failed to store file event: {exc}", exc)
