"""
tests/test_android_collector.py -- Unit tests for Android ADB package observer.
Calls real AndroidCollector methods with mocked subprocess/ADB output to verify:
  - package snapshot parsing
  - dumpsys metadata extraction (version, install time, installer, permissions, cert)
  - install & uninstall detection
  - reinstall recording (different firstInstallTime -> new event)
  - DB-persisted snapshot baseline across restarts
"""
from unittest.mock import MagicMock, patch
import pytest
from collectors.android_collector import AndroidCollector, get_adb_path


def test_get_adb_path_fallback():
    """Test get_adb_path returns a non-empty string."""
    path = get_adb_path()
    assert isinstance(path, str)
    assert len(path) > 0


def test_get_package_snapshot_calls_adb():
    """Test AndroidCollector.get_package_snapshot parses real pm output."""
    collector = AndroidCollector({"android_poll_interval_seconds": 10})
    fake_proc = MagicMock(
        returncode=0,
        stdout="package:com.android.chrome\npackage:org.forensics.harmless.test\npackage:com.example.app\n",
    )
    with patch("collectors.android_collector.subprocess.run", return_value=fake_proc) as mock_run:
        pkgs = collector.get_package_snapshot("emulator-5554")
    mock_run.assert_called_once()
    assert pkgs == {"com.android.chrome", "org.forensics.harmless.test", "com.example.app"}


def test_get_package_info_extracts_metadata():
    """Test AndroidCollector.get_package_info parses version, install time, installer, perms, cert."""
    collector = AndroidCollector({"android_poll_interval_seconds": 10})
    dumpsys_out = """
    Package [org.forensics.test] (12345):
      versionCode=42 minSdk=24 targetSdk=34
      versionName=2.1.0
      firstInstallTime=2026-11-10 08:30:00
      lastUpdateTime=2026-11-10 09:00:00
      installerPackageName=com.android.vending
      signatures=PackageSignatures{abc}
      SHA-256 digest: AA:BB:CC:DD:EE:FF
      requested permissions:
        android.permission.INTERNET
        android.permission.ACCESS_NETWORK_STATE
    """
    fake_proc = MagicMock(returncode=0, stdout=dumpsys_out)
    with patch("collectors.android_collector.subprocess.run", return_value=fake_proc):
        info = collector.get_package_info("emulator-5554", "org.forensics.test")

    assert info["version_name"] == "2.1.0"
    assert info["version_code"] == "42"
    assert info["first_install_time"] == "2026-11-10 08:30:00"
    assert info["last_update_time"] == "2026-11-10 09:00:00"
    assert info["installer_package"] == "com.android.vending"
    assert info["signing_cert"] == "AA:BB:CC:DD:EE:FF"
    assert "android.permission.INTERNET" in info["permissions"]
    assert "android.permission.ACCESS_NETWORK_STATE" in info["permissions"]


@pytest.mark.django_db
def test_android_install_uninstall_reinstall_and_persistence():
    """Test initial snapshot, install, uninstall, reinstall, and DB-persisted baseline."""
    from database_app.models import Event

    collector = AndroidCollector({"android_poll_interval_seconds": 10})

    # 1. Initial snapshot
    with patch.object(collector, "get_package_snapshot", return_value={"com.base.app"}):
        collector._check_device("emulator-5554")
    assert Event.objects.filter(event_type="android_package_observed").count() == 1

    # 2. New install
    install_info_v1 = {
        "version_name": "1.0",
        "version_code": "1",
        "first_install_time": "2026-11-10 10:00:00",
        "last_update_time": "2026-11-10 10:00:00",
        "installer_package": "com.android.shell",
        "permissions": ["android.permission.INTERNET"],
        "signing_cert": "11:22",
    }
    with patch.object(collector, "get_package_snapshot", return_value={"com.base.app", "org.test.pkg"}), \
         patch.object(collector, "get_package_info", return_value=install_info_v1):
        collector._check_device("emulator-5554")

    inst_ev = Event.objects.filter(event_type="apk_installed", source_record_id__contains="org.test.pkg").first()
    assert inst_ev is not None
    assert inst_ev.event_timestamp.hour == 10
    assert inst_ev.metadata["installer_package"] == "com.android.shell"

    # 3. Uninstall
    with patch.object(collector, "get_package_snapshot", return_value={"com.base.app"}):
        collector._check_device("emulator-5554")

    uninst_ev = Event.objects.filter(event_type="apk_uninstalled", source_record_id__contains="org.test.pkg").first()
    assert uninst_ev is not None

    # 4. Restart collector (new instance) -> loads persisted snapshot, then detects reinstall
    collector2 = AndroidCollector({"android_poll_interval_seconds": 10})
    install_info_v2 = {**install_info_v1, "first_install_time": "2026-11-10 12:00:00"}
    with patch.object(collector2, "get_package_snapshot", return_value={"com.base.app", "org.test.pkg"}), \
         patch.object(collector2, "get_package_info", return_value=install_info_v2):
        collector2._check_device("emulator-5554")

    # Both installs recorded (reinstall not dropped!) and baseline was NOT re-emitted
    assert Event.objects.filter(event_type="apk_installed", source_record_id__contains="org.test.pkg").count() == 2
    assert Event.objects.filter(event_type="android_package_observed").count() == 1
