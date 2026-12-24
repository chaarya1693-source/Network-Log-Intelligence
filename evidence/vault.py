"""
evidence/vault.py -- Evidence Vault for chain-of-custody management.

Provides acquire() and verify() operations.  Every read of evidence by
analysis code should go through log_access() so that a CustodyEntry is
appended.

Vault directory layout (all relative to PROJECT_ROOT):
  evidence/original_logs/<evidence_id>/<filename>  -- read-only source copy
  evidence/manifests/<evidence_id>.json             -- manifest (JSON)
  evidence/processed/<evidence_id>/<filename>       -- working copy (writable)
"""
from __future__ import annotations

import hashlib
import json
import logging
import os
import platform
import shutil
import stat
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

logger = logging.getLogger('collectors')


def _sha256_file(path: Path) -> str:
    """Compute SHA-256 of a file. Returns '' on error."""
    h = hashlib.sha256()
    try:
        with open(path, 'rb') as f:
            for chunk in iter(lambda: f.read(65536), b''):
                h.update(chunk)
        return h.hexdigest()
    except Exception as exc:
        logger.warning(f"vault: sha256 failed for {path}: {exc}")
        return ''


def _make_read_only(path: Path) -> None:
    """Remove write permissions from a file (best-effort)."""
    try:
        current = stat.S_IMODE(os.stat(path).st_mode)
        read_only = current & ~(stat.S_IWRITE | stat.S_IWGRP | stat.S_IWOTH)
        os.chmod(path, read_only)
    except Exception as exc:
        logger.warning(f"vault: could not set read-only on {path}: {exc}")


def _tool_versions() -> dict:
    return {
        'python': sys.version,
        'platform': platform.platform(),
        'vault_module': 'evidence.vault v1.0',
    }


def _project_root() -> Path:
    """Return the project root (parent of this file's directory)."""
    return Path(__file__).resolve().parent.parent


def acquire(
    source_path: str | Path,
    collector_name: str,
    source_description: str,
    evidence_type: str = 'file',
    actor: str = 'system',
) -> 'EvidenceFile':
    """
    Copy source_path into the vault and return an EvidenceFile ORM record.

    If a record with the same SHA-256 already exists, the existing EvidenceFile
    is returned and a new CustodyEntry is appended (the event is NOT dropped).
    A new working copy is created for each distinct acquisition if the working
    copy is absent.

    Steps:
      1. Hash source file.
      2. Check for existing EvidenceFile by hash.
         - New file: copy to original_logs/<evd_id>/, make read-only.
         - Duplicate: reuse existing vault path, append custody entry.
      3. Create/update working copy in processed/<evd_id>/.
      4. Write manifest JSON.
      5. Create/update DB records.
    """
    from django.utils import timezone as dj_tz
    from database_app.models import EvidenceFile, CustodyEntry

    source_path = Path(source_path)
    if not source_path.exists():
        raise FileNotFoundError(f"vault.acquire: source not found: {source_path}")

    root = _project_root()
    source_hash = _sha256_file(source_path)
    source_size = source_path.stat().st_size

    now_utc = datetime.now(timezone.utc)
    now_local = dj_tz.now()

    # Check for existing evidence with same hash
    existing = EvidenceFile.objects.filter(sha256_hash=source_hash).first() if source_hash else None

    if existing:
        evidence = existing
        is_new = False
        logger.info(
            f"vault.acquire: hash duplicate {source_hash[:16]}... -> reusing {evidence.evidence_id}"
        )
        # Ensure working copy exists for this acquisition context
        if evidence.working_path:
            working_dest = Path(evidence.working_path)
        else:
            working_dest = None
    else:
        is_new = True
        # Will be assigned after EvidenceFile.save() gives us the evidence_id
        evidence = EvidenceFile(
            original_filename=source_path.name,
            file_path=str(source_path),
            evidence_type=evidence_type,
            sha256_hash=source_hash,
            file_size=source_size,
            acquisition_timestamp=now_local,
            source_description=source_description,
            acquisition_method='vault_acquire',
            collector_name=collector_name,
        )
        evidence.save()  # generates evidence_id
        working_dest = None

    evd_id = evidence.evidence_id

    if is_new:
        # Create vault directories
        orig_dir = root / 'evidence' / 'original_logs' / evd_id
        proc_dir = root / 'evidence' / 'processed' / evd_id
        orig_dir.mkdir(parents=True, exist_ok=True)
        proc_dir.mkdir(parents=True, exist_ok=True)

        # Copy to original vault (read-only)
        orig_dest = orig_dir / source_path.name
        shutil.copy2(str(source_path), str(orig_dest))
        _make_read_only(orig_dest)

        # Verify the copy
        copy_hash = _sha256_file(orig_dest)
        if copy_hash != source_hash:
            logger.error(
                f"vault.acquire: hash mismatch after copy! "
                f"source={source_hash} copy={copy_hash}"
            )

        # Working copy
        working_dest = proc_dir / source_path.name
        shutil.copy2(str(source_path), str(working_dest))

        # Update paths
        evidence.vault_path = str(orig_dest)
        evidence.working_path = str(working_dest)
        evidence.save(update_fields=['vault_path', 'working_path'])

        # Write manifest
        manifest_dir = root / 'evidence' / 'manifests'
        manifest_dir.mkdir(parents=True, exist_ok=True)
        manifest = {
            'evidence_id': evd_id,
            'original_filename': source_path.name,
            'source_path': str(source_path),
            'vault_path': str(orig_dest),
            'working_path': str(working_dest),
            'sha256_source': source_hash,
            'sha256_vault_copy': copy_hash,
            'file_size': source_size,
            'acquisition_utc': now_utc.isoformat(),
            'acquisition_local': now_local.isoformat(),
            'acquirer': collector_name,
            'actor': actor,
            'source_description': source_description,
            'method': 'vault_acquire',
            'tool_versions': _tool_versions(),
        }
        with open(manifest_dir / f'{evd_id}.json', 'w', encoding='utf-8') as f:
            json.dump(manifest, f, indent=2)

        # Custody entry: acquired
        CustodyEntry.objects.create(
            evidence=evidence,
            actor=actor or collector_name,
            action='acquired',
            detail=f"Acquired from {source_path}; vault copy at {orig_dest}",
            hash_at_time=source_hash,
            result='ok',
        )
        logger.info(
            f"vault.acquire: {evd_id} acquired "
            f"({source_size} bytes, sha256={source_hash[:16]}...)"
        )
    else:
        # Duplicate hash: append custody entry for this new acquisition reference
        CustodyEntry.objects.create(
            evidence=evidence,
            actor=actor or collector_name,
            action='acquired',
            detail=(
                f"Duplicate hash acquisition: source={source_path}; "
                f"existing vault={evidence.vault_path}"
            ),
            hash_at_time=source_hash,
            result='ok',
        )

    return evidence


def verify(evidence: 'EvidenceFile', actor: str = 'system') -> dict:
    """
    Re-hash the vault original and working copy.
    Appends CustodyEntry + HashRecord rows; never overwrites history.

    Returns dict with keys: verified (bool), vault_hash, working_hash,
    expected_hash, detail.
    """
    from django.utils import timezone as dj_tz
    from database_app.models import CustodyEntry, HashRecord

    expected = evidence.sha256_hash
    vault_path = Path(evidence.vault_path) if evidence.vault_path else None
    working_path = Path(evidence.working_path) if evidence.working_path else None

    vault_hash = ''
    working_hash = ''
    vault_ok = False
    working_ok = False
    issues = []

    if vault_path and vault_path.exists():
        vault_hash = _sha256_file(vault_path)
        vault_ok = vault_hash == expected
        if not vault_ok:
            issues.append(f"vault mismatch: got {vault_hash[:16]}... expected {expected[:16]}...")
        HashRecord.objects.create(
            evidence=evidence,
            algorithm='sha256',
            value=vault_hash,
            result='match' if vault_ok else 'mismatch',
            target='original',
        )
    else:
        issues.append(f"vault file missing: {vault_path}")
        HashRecord.objects.create(
            evidence=evidence,
            algorithm='sha256',
            value='',
            result='missing',
            target='original',
        )

    if working_path and working_path.exists():
        working_hash = _sha256_file(working_path)
        working_ok = working_hash == expected
        if not working_ok:
            issues.append(
                f"working copy mismatch: got {working_hash[:16]}... expected {expected[:16]}..."
            )
        HashRecord.objects.create(
            evidence=evidence,
            algorithm='sha256',
            value=working_hash,
            result='match' if working_ok else 'mismatch',
            target='working',
        )
    else:
        working_ok = True  # Working copy absence is not a tamper indicator
        if working_path:
            issues.append(f"working copy missing (may have been cleaned up): {working_path}")

    overall_ok = vault_ok and working_ok
    result_code = 'ok' if overall_ok else 'hash_mismatch'
    detail = '; '.join(issues) if issues else 'All hashes verified OK'

    CustodyEntry.objects.create(
        evidence=evidence,
        actor=actor,
        action='verified',
        detail=detail,
        hash_at_time=vault_hash or working_hash,
        result=result_code,
    )

    # Update EvidenceFile.is_verified
    evidence.is_verified = overall_ok
    evidence.verification_timestamp = dj_tz.now()
    evidence.save(update_fields=['is_verified', 'verification_timestamp'])

    logger.info(
        f"vault.verify: {evidence.evidence_id} -> "
        f"{'OK' if overall_ok else 'MISMATCH'}: {detail}"
    )

    return {
        'verified': overall_ok,
        'vault_hash': vault_hash,
        'working_hash': working_hash,
        'expected_hash': expected,
        'detail': detail,
    }


def log_access(evidence: 'EvidenceFile', actor: str, detail: str = '') -> None:
    """
    Log that analysis code accessed this evidence.
    Call this whenever a collector or analysis module reads evidence data.
    """
    from database_app.models import CustodyEntry
    CustodyEntry.objects.create(
        evidence=evidence,
        actor=actor,
        action='accessed',
        detail=detail or f'Accessed by {actor}',
        hash_at_time=evidence.sha256_hash,
        result='ok',
    )
