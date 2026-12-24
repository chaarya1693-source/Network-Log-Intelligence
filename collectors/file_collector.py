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
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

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
        logger.info(f"{self.name}: watching {self._watch_dir}")
        return True

    def _collect_loop(self):
        """Start watchdog observer and block until stopped (ignores pre-existing files)."""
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
        try:
            while self._running:
                time.sleep(1)
        finally:
            self._observer.stop()
            self._observer.join()
            logger.info(f"{self.name}: watchdog observer stopped")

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
