"""
processing/normalizer.py -- Normalize raw collector events into standard format.
Handles timezone conversion, event_type normalization, and device ID normalization.
"""
import logging
import os
from datetime import datetime, timezone
from typing import Any, Optional

try:
    from zoneinfo import ZoneInfo
except ImportError:
    from backports.zoneinfo import ZoneInfo  # type: ignore[no-redef]

logger = logging.getLogger('collectors')

# Default timezone for naive timestamps (configurable via PROJECT_TIMEZONE env var).
# The brief specifies Asia/Kolkata as default for local input.
_tz_name = os.environ.get('PROJECT_TIMEZONE', 'Asia/Kolkata')
try:
    NAIVE_LOCAL_TZ = ZoneInfo(_tz_name)
except Exception:
    logger.warning(f"normalizer: unknown PROJECT_TIMEZONE {_tz_name!r}, falling back to UTC")
    NAIVE_LOCAL_TZ = timezone.utc  # type: ignore[assignment]

EVENT_TYPE_MAP = {
    'usb_connect': 'usb_connected',
    'usb_disconnect': 'usb_disconnected',
    'file_create': 'file_created',
    'file_modify': 'file_modified',
    'file_move': 'file_moved',
    'download_observed': 'file_download_observed',
    'apk_observed': 'apk_file_observed',
    'apk_install': 'apk_installed',
    'apk_uninstall': 'apk_uninstalled',
    'app_update': 'app_updated',
    'network': 'network_packet',
    'network_flow': 'network_flow',
    'android_package': 'android_package_observed',
}

VALID_EVENT_TYPES = {
    'usb_connected', 'usb_disconnected',
    'file_created', 'file_modified', 'file_moved', 'file_download_observed', 'file_deleted',
    'file_trashed', 'file_restored', 'file_missing',
    'apk_file_observed', 'apk_installed', 'apk_uninstalled', 'app_updated',
    'network_packet', 'network_flow',
    'android_package_observed',
}


def normalize_timestamp(ts: Any, *, assume_local: bool = True) -> Optional[datetime]:
    """
    Normalize any timestamp value to a UTC-aware datetime.

    - Aware datetimes: converted to UTC.
    - Naive datetimes: interpreted as NAIVE_LOCAL_TZ (default: Asia/Kolkata)
      when assume_local=True, or UTC when assume_local=False.
    - Unix floats/ints: assumed UTC.
    - ISO strings: parsed with fromisoformat(); 'Z' suffix handled.
    - Anything unparseable returns None -- timestamps are NEVER fabricated.
    """
    if ts is None:
        return None

    if isinstance(ts, datetime):
        if ts.tzinfo is None:
            ts = ts.replace(tzinfo=NAIVE_LOCAL_TZ if assume_local else timezone.utc)
        return ts.astimezone(timezone.utc)

    if isinstance(ts, (int, float)):
        try:
            return datetime.fromtimestamp(float(ts), tz=timezone.utc)
        except (ValueError, OSError, OverflowError):
            return None

    if isinstance(ts, str):
        s = ts.strip()
        if not s:
            return None
        # Normalise Z suffix
        s = s.replace('Z', '+00:00')
        # Try fromisoformat (handles most ISO 8601 variants on Python 3.7+)
        try:
            dt = datetime.fromisoformat(s)
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=NAIVE_LOCAL_TZ if assume_local else timezone.utc)
            return dt.astimezone(timezone.utc)
        except (ValueError, TypeError):
            pass
        # Last-resort: space-separated without TZ
        for fmt in ('%Y-%m-%d %H:%M:%S', '%Y-%m-%d %H:%M:%S.%f'):
            try:
                dt = datetime.strptime(s, fmt)
                dt = dt.replace(tzinfo=NAIVE_LOCAL_TZ if assume_local else timezone.utc)
                return dt.astimezone(timezone.utc)
            except (ValueError, TypeError):
                continue

    logger.warning(
        f"normalize_timestamp: cannot parse {ts!r} -- "
        "preserving integrity, NOT fabricating timestamp"
    )
    return None


def normalize_event_type(raw_type: str) -> str:
    """Map raw event type strings to canonical values."""
    if raw_type in VALID_EVENT_TYPES:
        return raw_type
    mapped = EVENT_TYPE_MAP.get(raw_type.lower().replace(' ', '_'), raw_type)
    if mapped not in VALID_EVENT_TYPES:
        logger.warning(f"normalize_event_type: unknown type {raw_type!r}, keeping as-is")
    return mapped


def normalize_device_id(device_id: str) -> str:
    """Normalize device IDs -- uppercase, strip excess whitespace."""
    if not device_id:
        return ''
    return device_id.strip().upper()[:512]


def normalize_source(source: str) -> str:
    """Normalize source string -- strip whitespace, truncate."""
    return (source or 'unknown').strip()[:200]


def normalize_event(raw: dict) -> dict:
    """
    Normalize a raw event dict. Returns a normalized dict ready for validation.
    Input keys: event_timestamp, event_type, source, description, source_record_id,
                collector_name, metadata, [device_id, vendor_id, product_id]
    """
    return {
        'event_timestamp': normalize_timestamp(raw.get('event_timestamp')),
        'event_type': normalize_event_type(str(raw.get('event_type', 'unknown'))),
        'source': normalize_source(str(raw.get('source', ''))),
        'description': str(raw.get('description', ''))[:1000],
        'source_record_id': str(raw.get('source_record_id', ''))[:512],
        'collector_name': str(raw.get('collector_name', ''))[:100],
        'metadata': raw.get('metadata', {}),
        # Pass through device fields for collectors that need them
        'device_id': str(raw.get('device_id', ''))[:512],
        'vendor_id': str(raw.get('vendor_id', ''))[:20],
        'product_id': str(raw.get('product_id', ''))[:20],
    }
