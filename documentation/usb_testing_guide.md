# Manual USB Collector Testing Guide (Windows)

> **Verification Status:** Unit tests with mocked `win32evtlog` (`tests/test_usb_collector.py`) pass. Live physical USB hardware capture should be verified on a dedicated, empty test USB flash drive.

## Manual Test Procedure (Physical USB Drive)

1. Start the orchestrator with the USB collector enabled:
   ```powershell
   .\.venv\Scripts\python.exe main.py --collectors usb --no-server
   ```
2. Insert a **dedicated, empty test USB flash drive** (do not use drives with personal data).
3. Wait 3–5 seconds and check `http://127.0.0.1:8000/usb/` for a `usb_connected` event.
4. Safely eject and remove the USB drive, and confirm a `usb_disconnected` event appears.

## Verification Command
To inspect Windows Kernel-PnP USB plug/unplug events directly in an **Administrator PowerShell**:
```powershell
Get-WinEvent -LogName 'Microsoft-Windows-Kernel-PnP/Configuration' -MaxEvents 20 | Format-List TimeCreated, Id, Message
```
