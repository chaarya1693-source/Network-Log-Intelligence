"""
forensics_core/ingest.py -- Single ingest_event() service for all collectors.

Usage:
    from forensics_core.ingest import ingest_event

    event, created = ingest_event(
        raw={
            'event_timestamp': <datetime | str | float>,
            'event_type': 'usb_connected',
            'source': 'Kernel-PnP/Device Management',
            'description': '...',
            'source_record_id': 'PnP#1234',
            'collector_name': 'USBCollector',
            'metadata': {...},
        },
        evidence=evidence_obj,   # optional EvidenceFile FK
        device=device_obj,       # optional Device FK
    )

The pipeline is: parse -> normalize -> validate -> dedup -> save.
Deduplication uses source_record_id + collector_name within duplicate_window_seconds
(config: forensics.duplicate_window_seconds, default 5).
No events are silently dropped; every call returns (Event, bool).
"""
from __future__ import annotations

import logging
import os
from datetime import datetime, timezone, timedelta
from typing import Optional, Tuple

logger = logging.getLogger('collectors')

# How many seconds counts as a true duplicate burst (same source_record_id)
_DEDUP_WINDOW_SECONDS: int = int(os.environ.get('FORENSICS_DEDUP_WINDOW', '5'))


def _load_dedup_window() -> int:
    """Read dedup window from config/settings.yaml if available."""
    try:
        import yaml
        from pathlib import Path
        cfg_path = Path(__file__).resolve().parent.parent / 'config' / 'settings.yaml'
        with open(cfg_path) as f:
            cfg = yaml.safe_load(f) or {}
        return int(cfg.get('forensics', {}).get('duplicate_window_seconds', _DEDUP_WINDOW_SECONDS))
    except Exception:
        return _DEDUP_WINDOW_SECONDS


_DEDUP_WINDOW: int = _load_dedup_window()


def _is_burst_duplicate(source_record_id: str, collector_name: str) -> bool:
    """
    Return True only if an event with the SAME source_record_id from the SAME
    collector was stored within the last DEDUP_WINDOW_SECONDS.

    This prevents exact re-delivery bursts (e.g., watchdog fires twice for the
    same inode within 5 s) while allowing legitimate re-observations of the
    same source record at a later time.
    """
    if not source_record_id:
        return False
    try:
        from database_app.models import Event
        from django.utils import timezone as dj_tz
        cutoff = dj_tz.now() - timedelta(seconds=_DEDUP_WINDOW)
        return Event.objects.filter(
            source_record_id=source_record_id,
            collector_name=collector_name,
            collection_timestamp__gte=cutoff,
        ).exists()
    except Exception as exc:
        logger.debug(f"ingest: burst-dedup check failed: {exc}")
        return False


def ingest_event(
    raw: dict,
    *,
    evidence: Optional[object] = None,
    device: Optional[object] = None,
) -> Tuple[object, bool]:
    """
    Parse, normalize, validate, dedup, and save one raw event dict.

    Parameters
    ----------
    raw : dict
        Keys: event_timestamp, event_type, source, description,
              source_record_id, collector_name, metadata.
              Any extra keys are ignored.
    evidence : EvidenceFile | None
        Pre-fetched EvidenceFile FK to attach. The caller is responsible
        for acquiring the evidence into the vault before calling ingest_event.
    device : Device | None
        Pre-fetched Device FK to attach.

    Returns
    -------
    (event, created) : (Event, bool)
        created=False if the event was a burst duplicate (not saved again).
        created=False events still return the existing Event row.
    """
    from processing.parser import parse_raw_event
    from processing.normalizer import normalize_event
    from processing.validator import validate_event
    from database_app.models import Event

    # 1. Parse
    parsed = parse_raw_event(raw)

    # 2. Normalize
    normalized = normalize_event(parsed)

    # 3. Validate
    validation_status = validate_event(normalized)

    source_record_id = normalized.get('source_record_id', '')
    collector_name = normalized.get('collector_name', '')

    # 4. Dedup: burst duplicate check only
    if source_record_id and _is_burst_duplicate(source_record_id, collector_name):
        logger.debug(
            f"ingest: burst duplicate suppressed "
            f"(source_record_id={source_record_id!r}, window={_DEDUP_WINDOW}s)"
        )
        # Return the existing event rather than None so callers can still reference it
        existing = Event.objects.filter(
            source_record_id=source_record_id,
            collector_name=collector_name,
        ).order_by('-collection_timestamp').first()
        if existing:
            return existing, False
        # Fallthrough: somehow the check said duplicate but no row found — save anyway

    # 5. Save
    try:
        event = Event.objects.create(
            event_timestamp=normalized['event_timestamp'],
            event_type=normalized['event_type'],
            source=normalized['source'],
            description=normalized.get('description', ''),
            source_record_id=source_record_id,
            collector_name=collector_name,
            validation_status=validation_status,
            metadata=normalized.get('metadata', {}),
            evidence=evidence,
            device=device,
        )
        logger.debug(
            f"ingest: saved {event.event_id} "
            f"({event.event_type}, status={validation_status})"
        )
        return event, True
    except Exception as exc:
        logger.error(f"ingest: failed to save event: {exc}", exc_info=exc)
        raise
