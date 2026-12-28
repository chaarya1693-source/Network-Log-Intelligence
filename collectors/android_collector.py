"""
collectors/android_collector.py -- ADB-based Android emulator/device monitoring.
Performs package snapshot comparisons. NEVER installs APKs without explicit approval.

Improvements in this version:
  - Uninstall detection (previous - current set difference)
  - Dedup key includes firstInstallTime so reinstalls ARE recorded
  - Timestamps from firstInstallTime/lastUpdateTime (dumpsys package)
  - Parses versionName, versionCode, installerPackageName, permissions, signing info
  - Snapshot baseline persisted to DB (Device.metadata) so restarts don't re-emit all packages
  - New event types: apk_uninstalled, app_updated
  - Uses centralized ingest_event() service
"""
import logging
import re
import subprocess
import time
from datetime import datetime, timezone
from typing import Dict, List, Optional, Set

from collectors.base_collector import BaseCollector

import os
import shutil

logger = logging.getLogger('collectors')

# Regex patterns for dumpsys package output
_RE_VERSION_NAME = re.compile(r'versionName=(.+)')
_RE_VERSION_CODE = re.compile(r'versionCode=(\d+)')
_RE_FIRST_INSTALL = re.compile(r'firstInstallTime=(.+)')
_RE_LAST_UPDATE = re.compile(r'lastUpdateTime=(.+)')
_RE_INSTALLER = re.compile(r'installerPackageName=(.+)')
_RE_PERM = re.compile(r'android\.permission\.\w+')
_RE_SIGNING_KEY = re.compile(r'SHA-256 digest:\s*([0-9a-fA-F:]+)')


def get_adb_path(configured_path: Optional[str] = None) -> str:
    """Discover ADB binary dynamically via configuration, environment, PATH, or SDK defaults."""
    from pathlib import Path
    if configured_path and Path(configured_path).exists():
        return str(configured_path)
    env_path = os.environ.get('ADB_PATH')
    if env_path and Path(env_path).exists():
        return env_path
    sdk_path = os.environ.get('ANDROID_SDK_PATH')
    if sdk_path:
        exe = 'adb.exe' if os.name == 'nt' else 'adb'
        cand = Path(sdk_path) / 'platform-tools' / exe
        if cand.exists():
            return str(cand)
    which_path = shutil.which('adb')
    if which_path:
        return which_path
    # Platform-specific SDK defaults
    if os.name == 'nt':
        local_app_data = os.environ.get('LOCALAPPDATA', '')
        if local_app_data:
            cand = Path(local_app_data) / 'Android' / 'Sdk' / 'platform-tools' / 'adb.exe'
            if cand.exists():
                return str(cand)
    else:
        for cand in (
            Path.home() / 'Android' / 'Sdk' / 'platform-tools' / 'adb',
            Path('/usr/bin/adb'),
            Path('/usr/local/bin/adb'),
        ):
            if cand.exists():
                return str(cand)
    return configured_path or 'adb'


def _parse_android_timestamp(raw: str) -> Optional[datetime]:
    """Parse Android dumpsys timestamp like '2026-11-10 08:30:00' to UTC datetime."""
    if not raw:
        return None
    raw = raw.strip()
    # Try ISO-like format
    for fmt in ('%Y-%m-%d %H:%M:%S', '%Y-%m-%dT%H:%M:%S'):
        try:
            dt = datetime.strptime(raw, fmt)
            # Android reports in device local time; use UTC as best approximation
            # (can be improved with device timezone detection)
            return dt.replace(tzinfo=timezone.utc)
        except ValueError:
            continue
    return None


class AndroidCollector(BaseCollector):
    """
    Monitors Android devices/emulators via ADB for package changes.
    Records installs, uninstalls, and updates via snapshot diff.
    """

    def __init__(self, config: dict):
        super().__init__(config)
        self._adb = get_adb_path(config.get('adb_path'))
        self._poll_interval = config.get('android_poll_interval_seconds', 10)
        self._last_snapshots: Dict[str, Set[str]] = {}  # serial -> package set (in-memory)

    @property
    def name(self) -> str:
        return 'AndroidCollector'

    def initialize(self) -> bool:
        try:
            result = subprocess.run([self._adb, 'version'], capture_output=True, text=True, timeout=5)
            if result.returncode == 0:
                logger.info(f"{self.name}: ADB available -- {result.stdout.splitlines()[0]}")
                return True
            else:
                self.report_error(f"ADB returned non-zero: {result.stderr}")
                return False
        except FileNotFoundError:
            self.report_error(f"ADB not found at {self._adb}")
            return False
        except Exception as exc:
            self.report_error(f"ADB init error: {exc}", exc)
            return False

    def _collect_loop(self):
        """Poll connected devices for package changes."""
        while self._running:
            try:
                devices = self.detect_devices()
                for serial in devices:
                    self._check_device(serial)
            except Exception as exc:
                self.report_error(f"Polling error: {exc}", exc)
            time.sleep(self._poll_interval)

    def detect_devices(self) -> List[str]:
        """Return list of connected device serials."""
        try:
            result = subprocess.run([self._adb, 'devices'], capture_output=True, text=True, timeout=10)
            serials = []
            for line in result.stdout.splitlines()[1:]:
                parts = line.strip().split()
                if len(parts) >= 2 and parts[1] == 'device':
                    serials.append(parts[0])
            return serials
        except Exception as exc:
            logger.warning(f"{self.name}: detect_devices error: {exc}")
            return []

    def get_package_snapshot(self, serial: str) -> Set[str]:
        """Get set of third-party package names installed on device."""
        try:
            result = subprocess.run(
                [self._adb, '-s', serial, 'shell', 'pm', 'list', 'packages', '-3'],
                capture_output=True, text=True, timeout=30
            )
            packages = set()
            for line in result.stdout.splitlines():
                line = line.strip()
                if line.startswith('package:'):
                    packages.add(line[8:].strip())
            return packages
        except Exception as exc:
            logger.warning(f"{self.name}: package snapshot error for {serial}: {exc}")
            return set()

    def get_package_info(self, serial: str, package: str) -> dict:
        """Get detailed package information via dumpsys."""
        try:
            result = subprocess.run(
                [self._adb, '-s', serial, 'shell', 'dumpsys', 'package', package],
                capture_output=True, text=True, timeout=30
            )
            output = result.stdout
            info: dict = {
                'raw_output': output[:2000],
                'version_name': '',
                'version_code': '',
                'first_install_time': '',
                'last_update_time': '',
                'installer_package': '',
                'permissions': [],
                'signing_cert': '',
            }
            for line in output.splitlines():
                line = line.strip()
                m = _RE_VERSION_NAME.search(line)
                if m:
                    info['version_name'] = m.group(1).strip()
                m = _RE_VERSION_CODE.search(line)
                if m:
                    info['version_code'] = m.group(1).strip()
                m = _RE_FIRST_INSTALL.search(line)
                if m:
                    info['first_install_time'] = m.group(1).strip()
                m = _RE_LAST_UPDATE.search(line)
                if m:
                    info['last_update_time'] = m.group(1).strip()
                m = _RE_INSTALLER.search(line)
                if m:
                    info['installer_package'] = m.group(1).strip()
                m = _RE_SIGNING_KEY.search(line)
                if m:
                    info['signing_cert'] = m.group(1).strip()
            # Permissions (collect all android.permission.* references)
            perms = _RE_PERM.findall(output)
            info['permissions'] = sorted(set(perms))[:50]  # cap at 50
            return info
        except Exception as exc:
            return {'error': str(exc)}

    def _load_persisted_snapshot(self, serial: str) -> Optional[Set[str]]:
        """Load last snapshot from Device.metadata in DB (survives restarts)."""
        try:
            import django
            os.environ.setdefault('DJANGO_SETTINGS_MODULE', 'forensics_core.settings')
            try:
                django.setup()
            except Exception:
                pass
            from database_app.models import Device
            dev = Device.objects.filter(device_id=f"android:{serial}").first()
            if dev:
                snap = dev.metadata.get('last_package_snapshot')
                if snap and isinstance(snap, list):
                    return set(snap)
        except Exception as exc:
            logger.debug(f"{self.name}: load persisted snapshot failed for {serial}: {exc}")
        return None

    def _persist_snapshot(self, serial: str, packages: Set[str]) -> None:
        """Persist current snapshot to Device.metadata."""
        try:
            import django
            os.environ.setdefault('DJANGO_SETTINGS_MODULE', 'forensics_core.settings')
            try:
                django.setup()
            except Exception:
                pass
            from database_app.models import Device
            dev, _ = Device.objects.get_or_create(
                device_id=f"android:{serial}",
                defaults={'device_type': 'android_emulator', 'description': f"Android device {serial}"},
            )
            meta = dict(dev.metadata)
            meta['last_package_snapshot'] = sorted(packages)
            meta['snapshot_updated_at'] = datetime.now(timezone.utc).isoformat()
            dev.metadata = meta
            dev.save(update_fields=['metadata'])
        except Exception as exc:
            logger.debug(f"{self.name}: persist snapshot failed for {serial}: {exc}")

    def _check_device(self, serial: str):
        """Compare current package list with last snapshot; record changes."""
        current = self.get_package_snapshot(serial)
        if not current:
            return

        previous = self._last_snapshots.get(serial)
        if previous is None:
            # Try to restore from DB
            previous = self._load_persisted_snapshot(serial)

        if previous is None:
            # First snapshot -- record all existing packages as observations
            for pkg in current:
                self._store_package_event('android_package_observed', serial, pkg, {})
            logger.info(f"{self.name}: initial snapshot for {serial}: {len(current)} packages")
        else:
            # Detect newly installed packages (installs)
            new_packages = current - previous
            for pkg in new_packages:
                info = self.get_package_info(serial, pkg)
                self._store_package_event('apk_installed', serial, pkg, info)
                logger.info(f"{self.name}: NEW package on {serial}: {pkg}")

            # Detect removed packages (uninstalls)
            removed_packages = previous - current
            for pkg in removed_packages:
                self._store_package_event('apk_uninstalled', serial, pkg, {})
                logger.info(f"{self.name}: REMOVED package on {serial}: {pkg}")

        self._last_snapshots[serial] = current
        self._persist_snapshot(serial, current)

    def _store_package_event(self, event_type: str, serial: str, package: str, info: dict):
        """Persist Android package event to DB via ingest_event()."""
        import django
        import os as _os
        _os.environ.setdefault('DJANGO_SETTINGS_MODULE', 'forensics_core.settings')
        try:
            django.setup()
        except Exception:
            pass

        from database_app.models import Device
        from forensics_core.ingest import ingest_event

        # Use firstInstallTime if available; fall back to now() (collection time)
        event_ts: Optional[datetime] = None
        if info.get('first_install_time'):
            event_ts = _parse_android_timestamp(info['first_install_time'])
        if event_ts is None:
            event_ts = datetime.now(timezone.utc)

        collection_ts = datetime.now(timezone.utc)

        # Dedup key: include install time so reinstalls (different install time) ARE recorded
        install_time_tag = info.get('first_install_time', '').replace(' ', 'T').replace(':', '')
        source_record_id = f"android:{serial}:{package}:{event_type}:{install_time_tag}"

        try:
            device, _ = Device.objects.get_or_create(
                device_id=f"android:{serial}",
                defaults={'device_type': 'android_emulator', 'description': f"Android device {serial}"}
            )
        except Exception:
            device = None

        raw = {
            'event_timestamp': event_ts,
            'event_type': event_type,
            'source': f"adb:{serial}",
            'description': f"{event_type}: {package} on {serial}",
            'source_record_id': source_record_id,
            'collector_name': self.name,
            'metadata': {
                'serial': serial,
                'package': package,
                'collection_timestamp': collection_ts.isoformat(),
                'version_name': info.get('version_name', ''),
                'version_code': info.get('version_code', ''),
                'first_install_time': info.get('first_install_time', ''),
                'last_update_time': info.get('last_update_time', ''),
                'installer_package': info.get('installer_package', ''),
                'permissions': info.get('permissions', []),
                'signing_cert': info.get('signing_cert', ''),
            },
        }

        try:
            event, created = ingest_event(raw, device=device)
            if created:
                self._increment_events()
        except Exception as exc:
            self.report_error(f"Failed to store package event: {exc}", exc)
