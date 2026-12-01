"""
processing/deduplicator.py -- Duplicate-event detection.

Strategy:
  - Burst dedup: same source_record_id from same collector within
    DEDUP_WINDOW_SECONDS (default 5) => suppress.  Implemented in
    forensics_core/ingest.py via _is_burst_duplicate().
  - Hash dedup (EvidenceFile): a file with the same SHA-256 reuses the
    existing EvidenceFile record but DOES generate a new Event and a new
    CustodyEntry.  This module's is_duplicate_hash() now returns the
    existing EvidenceFile (or None) rather than a bare bool, so callers
    can link the new event to it.

Legacy is_duplicate() is kept for backward compatibility but is now a
thin wrapper around _is_burst_duplicate() from ingest.py.
"""
from __future__ import annotations

import logging
from datetime import timedelta
from typing import Optional

logger = logging.getLogger('collectors')

DEDUP_WINDOW_SECONDS = 5


def is_duplicate(source_record_id: str, collector_name: str) -> bool:
    """
    Legacy burst-duplicate check.
    Returns True if the same source_record_id was stored within
    DEDUP_WINDOW_SECONDS by the same collector.

    NOTE: Prefer using ingest_event() from forensics_core.ingest which
    centralises this logic.  This function is kept for callers that have
    not yet migrated.
    """
    if not source_record_id:
        return False
    try:
        import django
        import os
        os.environ.setdefault('DJANGO_SETTINGS_MODULE', 'forensics_core.settings')
        try:
            django.setup()
        except Exception:
            pass
        from database_app.models import Event
        from django.utils import timezone as dj_tz
        cutoff = dj_tz.now() - timedelta(seconds=DEDUP_WINDOW_SECONDS)
        return Event.objects.filter(
            source_record_id=source_record_id,
            collector_name=collector_name,
            collection_timestamp__gte=cutoff,
        ).exists()
    except Exception as exc:
        logger.debug(f"deduplicator: DB check failed: {exc}")
        return False


def find_duplicate_evidence(sha256_hash: str) -> Optional[object]:
    """
    Return the existing EvidenceFile for this SHA-256, or None if not found.
    The caller MUST still create a new Event referencing it.
    """
    if not sha256_hash:
        return None
    try:
        import django
        import os
        os.environ.setdefault('DJANGO_SETTINGS_MODULE', 'forensics_core.settings')
        try:
            django.setup()
        except Exception:
            pass
        from database_app.models import EvidenceFile
        return EvidenceFile.objects.filter(sha256_hash=sha256_hash).first()
    except Exception as exc:
        logger.debug(f"deduplicator: hash DB check failed: {exc}")
        return None


def is_duplicate_hash(sha256_hash: str) -> bool:
    """
    Backward-compat bool wrapper.  Prefer find_duplicate_evidence() so
    you can reference the existing record.
    """
    return find_duplicate_evidence(sha256_hash) is not None
