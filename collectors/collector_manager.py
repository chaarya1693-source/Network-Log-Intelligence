"""
collectors/collector_manager.py -- Shared lazy-singleton collector registry.

Works identically under main.py and manage.py runserver.
Import and use get_registry() to access the running collector dict.
"""
from __future__ import annotations

import logging
import threading
from typing import Dict, Optional

logger = logging.getLogger('collectors')

_registry: Dict[str, object] = {}
_lock = threading.Lock()
_initialized = False


def get_registry() -> Dict[str, object]:
    """Return the current collector registry (may be empty if not started)."""
    return _registry


def register(collector: object) -> None:
    """Register a collector instance by its .name property."""
    with _lock:
        name = getattr(collector, 'name', str(collector))
        _registry[name] = collector
        logger.debug(f"collector_manager: registered {name}")


def unregister(name: str) -> None:
    """Remove a collector from the registry."""
    with _lock:
        _registry.pop(name, None)


def build_default_registry(config: dict) -> Dict[str, object]:
    """
    Instantiate all collectors from config and register them.
    Called once from main.py (or in tests).
    Does NOT start any collectors -- call collector.start() separately.
    """
    import sys

    with _lock:
        _registry.clear()

    enabled = config.get('enabled_collectors', ['file', 'network', 'android', 'usb'])

    if 'file' in enabled:
        try:
            from collectors.file_collector import FileCollector
            c = FileCollector(config)
            register(c)
        except Exception as exc:
            logger.error(f"collector_manager: FileCollector init failed: {exc}")

    if 'network' in enabled:
        try:
            from collectors.network_collector import NetworkCollector
            c = NetworkCollector(config)
            register(c)
        except Exception as exc:
            logger.error(f"collector_manager: NetworkCollector init failed: {exc}")

    if 'android' in enabled:
        try:
            from collectors.android_collector import AndroidCollector
            c = AndroidCollector(config)
            register(c)
        except Exception as exc:
            logger.error(f"collector_manager: AndroidCollector init failed: {exc}")

    if 'usb' in enabled:
        try:
            if sys.platform == 'win32':
                from collectors.usb_collector import USBCollector
                c = USBCollector(config)
            else:
                from collectors.usb_collector_linux import LinuxUSBCollector
                c = LinuxUSBCollector(config)
            register(c)
        except Exception as exc:
            logger.error(f"collector_manager: USBCollector init failed: {exc}")

    logger.info(f"collector_manager: registered {list(_registry.keys())}")
    return _registry
