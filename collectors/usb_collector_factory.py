"""
collectors/usb_collector_factory.py -- USB collector factory.
"""
from __future__ import annotations

import sys
from collectors.base_collector import BaseCollector


def create_usb_collector(config: dict) -> BaseCollector:
    """Return the Windows USB collector for this platform."""
    if sys.platform == 'win32':
        from collectors.usb_collector import USBCollector
        return USBCollector(config)
    raise NotImplementedError('USB collector is currently configured for Windows only.')

