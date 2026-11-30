"""
collectors/usb_collector_factory.py -- Platform-aware USB collector factory.
Selects LinuxUSBCollector on Linux/POSIX and USBCollector on Windows.
"""
from __future__ import annotations

import sys
from collectors.base_collector import BaseCollector


def create_usb_collector(config: dict) -> BaseCollector:
    """Return the appropriate USB collector for the current platform."""
    if sys.platform == 'win32':
        from collectors.usb_collector import USBCollector
        return USBCollector(config)
    from collectors.usb_collector_linux import LinuxUSBCollector
    return LinuxUSBCollector(config)
