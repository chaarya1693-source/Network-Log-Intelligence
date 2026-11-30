# Manual USB Collector Testing Guide (Linux & Windows)

> **Verification Status:** Unit tests with mocked/injected udev events (`tests/test_usb_linux_collector.py`) and mocked `win32evtlog` (`tests/test_usb_collector.py`) pass. Live physical USB hardware capture is **UNVERIFIED** until run on a physical machine with a test USB drive.

## Prerequisites (Ubuntu 24.04 Linux)

1. Install Linux dependencies:
   ```bash
   pip install -r requirements/linux.txt
   ```
2. Ensure your user is in the `plugdev` group (required for unprivileged udev/USB device access):
   ```bash
   sudo usermod -aG plugdev "$USER"
   # Log out and back in for group membership to take effect
   ```
3. Verify the environment:
   ```bash
   ./scripts/verify_environment.sh
   ```

## Manual Test Procedure (Physical USB Drive)

1. Start the orchestrator with the USB collector enabled:
   ```bash
   ./scripts/run_project.sh dev
   # or directly:
   COLLECTORS=usb ./scripts/run_project.sh dev
   ```
2. Insert a **dedicated, empty test USB flash drive** (do not use drives with personal data).
3. Wait 2 seconds, then check the dashboard at `http://127.0.0.1:8000/usb/` or query the API:
   - Confirm a `usb_connected` event appears with `ID_VENDOR_ID`, `ID_MODEL_ID`, `ID_SERIAL_SHORT`, and `source="linux/udev"`.
4. Safely unmount/eject and remove the USB drive.
5. Confirm a `usb_disconnected` event appears with `connection_duration_seconds` in its metadata.
6. Check `forensics.log` for any udev permission errors.

## Windows Note
On Windows, `collectors/usb_collector.py` uses `win32evtlog.EvtSubscribe` on `Microsoft-Windows-Kernel-PnP/Device Management` and is currently **UNVERIFIED** on real hardware.
