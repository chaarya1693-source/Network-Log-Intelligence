"""
api_app/views.py -- JSON API views for ForensicsOS dashboard and external clients.
All endpoints return application/json.

Authentication
--------------
  - If FORENSICS_API_TOKEN is set in settings: bearer token required on all endpoints.
    Header: Authorization: Bearer <token>
  - If token is empty and DEBUG=True: unauthenticated access allowed (dev mode only).
  - Mutating endpoints (start/stop/import) always require a valid token in production.

Path restriction
----------------
  /api/network/import/ only accepts files inside FORENSICS_IMPORT_DIR.
"""
from __future__ import annotations

import json
import logging
import os
from datetime import datetime
from pathlib import Path

from django.conf import settings
from django.contrib.auth.decorators import login_not_required
from django.http import JsonResponse
from django.views.decorators.http import require_http_methods

logger = logging.getLogger('collectors')


# ---------------------------------------------------------------------------
# Auth helper
# ---------------------------------------------------------------------------

def _check_token(request) -> bool:
    """
    Return True if the request is authenticated via:
    - Authenticated Django session user (`request.user.is_authenticated`).
    - 'Authorization: Bearer <token>' header.
    - 'X-API-Token: <token>' header (legacy).
    - In DEBUG mode with no token configured, returns True.
    """
    user = getattr(request, 'user', None)
    if user is not None and getattr(user, 'is_authenticated', False):
        return True

    token = getattr(settings, 'FORENSICS_API_TOKEN', '')
    if not token:
        # No token configured
        if settings.DEBUG:
            return True  # Allow in debug
        # In production without a configured token, deny all mutating actions
        return False

    auth_header = request.META.get('HTTP_AUTHORIZATION', '')
    if auth_header.startswith('Bearer '):
        return auth_header[7:] == token
    # Legacy header
    return request.META.get('HTTP_X_API_TOKEN', '') == token


def _require_auth(request):
    """Return a 401 JsonResponse if not authenticated, else None."""
    if not _check_token(request):
        return JsonResponse({'error': 'Authentication required'}, status=401)
    return None


# ---------------------------------------------------------------------------
# Shared collector registry (lazy singleton from collector_manager)
# ---------------------------------------------------------------------------

def _get_registry() -> dict:
    """Return the live collector registry from the shared manager."""
    try:
        from collectors.collector_manager import get_registry
        return get_registry()
    except Exception:
        return {}


# ---------------------------------------------------------------------------
# Serializers
# ---------------------------------------------------------------------------

def _serialize_event(ev) -> dict:
    return {
        'id': ev.id,
        'event_id': ev.event_id,
        'event_timestamp': ev.event_timestamp.isoformat(),
        'event_type': ev.event_type,
        'source': ev.source,
        'description': ev.description,
        'validation_status': ev.validation_status,
        'collector_name': ev.collector_name,
        'device_id': ev.device.device_id if ev.device else None,
        'evidence_id': ev.evidence.evidence_id if ev.evidence else None,
        'metadata': ev.metadata,
    }


def _serialize_evidence(ev) -> dict:
    return {
        'id': ev.id,
        'evidence_id': ev.evidence_id,
        'original_filename': ev.original_filename,
        'evidence_type': ev.evidence_type,
        'sha256_hash': ev.sha256_hash,
        'file_size': ev.file_size,
        'acquisition_timestamp': ev.acquisition_timestamp.isoformat(),
        'is_verified': ev.is_verified,
        'collector_name': ev.collector_name,
        'source_description': ev.source_description,
        'vault_path': ev.vault_path,
    }


# ---------------------------------------------------------------------------
# Read endpoints (authenticated in production)
# ---------------------------------------------------------------------------

@login_not_required
def stats_view(request):
    """GET /api/stats/ -- overview counts for all event types."""
    auth_err = _require_auth(request)
    if auth_err:
        return auth_err

    from database_app.models import Event, EvidenceFile, CollectorRun
    from django.db.models import Count

    counts = dict(
        Event.objects.values('event_type').annotate(c=Count('id')).values_list('event_type', 'c')
    )
    return JsonResponse({
        'total_events': Event.objects.count(),
        'total_evidence': EvidenceFile.objects.count(),
        'total_runs': CollectorRun.objects.count(),
        'by_type': counts,
        'active_collectors': list(_get_registry().keys()),
    })


@login_not_required
def events_view(request):
    """GET /api/events/?type=&start=&end=&search=&page= -- paginated event list."""
    auth_err = _require_auth(request)
    if auth_err:
        return auth_err

    from database_app.models import Event

    event_type = request.GET.get('type', '')
    start = request.GET.get('start', '')
    end = request.GET.get('end', '')
    search = request.GET.get('search', '')
    page = max(1, int(request.GET.get('page', 1)))
    per_page = 25

    qs = Event.objects.select_related('device', 'evidence').order_by('-event_timestamp')
    if event_type:
        qs = qs.filter(event_type=event_type)
    if start:
        try:
            qs = qs.filter(event_timestamp__gte=datetime.fromisoformat(start))
        except ValueError:
            pass
    if end:
        try:
            qs = qs.filter(event_timestamp__lte=datetime.fromisoformat(end))
        except ValueError:
            pass
    if search:
        qs = qs.filter(description__icontains=search)

    total = qs.count()
    offset = (page - 1) * per_page
    events = list(qs[offset:offset + per_page])

    return JsonResponse({
        'total': total,
        'page': page,
        'per_page': per_page,
        'total_pages': max(1, (total + per_page - 1) // per_page),
        'results': [_serialize_event(e) for e in events],
    })


@login_not_required
def flows_view(request):
    """GET /api/flows/?device=<mac_or_ip> -- list NetworkFlows (with cross-identifier lookup)."""
    auth_err = _require_auth(request)
    if auth_err:
        return auth_err

    from database_app.models import NetworkFlow
    from devices.resolver import flows_for

    device_ident = (request.GET.get('device') or '').strip()
    if device_ident:
        qs = flows_for(device_ident).select_related('device', 'evidence')
    else:
        qs = NetworkFlow.objects.select_related('device', 'evidence').order_by('-flow_start')

    flows = list(qs[:100])
    return JsonResponse({
        'results': [
            {
                'flow_id': f.flow_id,
                'device_id': f.device.device_id if f.device else None,
                'src_ip': f.src_ip,
                'dst_ip': f.dst_ip,
                'src_mac': f.src_mac,
                'dst_mac': f.dst_mac,
                'src_port': f.src_port,
                'dst_port': f.dst_port,
                'protocol': f.protocol,
                'packets_fwd': f.packets_fwd,
                'bytes_fwd': f.bytes_fwd,
                'packets_bwd': f.packets_bwd,
                'bytes_bwd': f.bytes_bwd,
                'duration_seconds': f.duration_seconds,
                'state': f.state,
                'flow_start': f.flow_start.isoformat() if f.flow_start else None,
            }
            for f in flows
        ]
    })


@login_not_required
def evidence_view(request):
    """GET /api/evidence/ -- list all evidence files."""
    auth_err = _require_auth(request)
    if auth_err:
        return auth_err

    from database_app.models import EvidenceFile
    evidence = EvidenceFile.objects.all().order_by('-acquisition_timestamp')[:100]
    return JsonResponse({'results': [_serialize_evidence(e) for e in evidence]})


@login_not_required
def collectors_view(request):
    """GET /api/collectors/ -- collector statuses from registry + DB run history."""
    auth_err = _require_auth(request)
    if auth_err:
        return auth_err

    from database_app.models import CollectorRun
    registry = _get_registry()
    statuses = {name: c.get_status() for name, c in registry.items()}

    runs = CollectorRun.objects.order_by('-start_time')[:10]
    recent_runs = [
        {
            'id': r.id,
            'collector_name': r.collector_name,
            'status': r.status,
            'start_time': r.start_time.isoformat(),
            'end_time': r.end_time.isoformat() if r.end_time else None,
            'event_count': r.event_count,
            'error_count': r.error_count,
        }
        for r in runs
    ]
    return JsonResponse({'statuses': statuses, 'recent_runs': recent_runs})


# ---------------------------------------------------------------------------
# Write endpoints -- always require auth token
# ---------------------------------------------------------------------------

@login_not_required
@require_http_methods(['POST'])
def collector_start_view(request):
    """POST /api/collectors/start/ {name: 'FileCollector'} -- start a collector."""
    auth_err = _require_auth(request)
    if auth_err:
        return auth_err

    try:
        body = json.loads(request.body)
        name = body.get('name', '')
    except Exception:
        return JsonResponse({'error': 'Invalid JSON'}, status=400)

    registry = _get_registry()
    collector = registry.get(name)
    if not collector:
        return JsonResponse({'error': f'Collector {name!r} not found in registry'}, status=404)
    if collector.is_running:
        return JsonResponse({'message': f'{name} is already running'})
    collector.start()
    return JsonResponse({'message': f'{name} started'})


@login_not_required
@require_http_methods(['POST'])
def collector_stop_view(request):
    """POST /api/collectors/stop/ {name: 'FileCollector'} -- stop a collector."""
    auth_err = _require_auth(request)
    if auth_err:
        return auth_err

    try:
        body = json.loads(request.body)
        name = body.get('name', '')
    except Exception:
        return JsonResponse({'error': 'Invalid JSON'}, status=400)

    registry = _get_registry()
    collector = registry.get(name)
    if not collector:
        return JsonResponse({'error': f'Collector {name!r} not found in registry'}, status=404)
    if not collector.is_running:
        return JsonResponse({'message': f'{name} is not running'})
    collector.stop()
    return JsonResponse({'message': f'{name} stopped'})


@login_not_required
@require_http_methods(['POST'])
def network_import_view(request):
    """
    POST /api/network/import/ {filepath: '...'} -- import PCAP file.

    Security: filepath must resolve to a path inside FORENSICS_IMPORT_DIR.
    No absolute paths outside the import directory are accepted.
    """
    auth_err = _require_auth(request)
    if auth_err:
        return auth_err

    try:
        body = json.loads(request.body)
        filepath = body.get('filepath', '')
    except Exception:
        return JsonResponse({'error': 'Invalid JSON'}, status=400)

    if not filepath:
        return JsonResponse({'error': 'filepath required'}, status=400)

    # Resolve and validate path is inside the configured import directory
    import_dir = Path(getattr(settings, 'FORENSICS_IMPORT_DIR',
                              Path(settings.BASE_DIR) / 'test_data' / 'network_samples')).resolve()
    try:
        resolved = Path(filepath).resolve()
        resolved.relative_to(import_dir)  # Raises ValueError if outside
    except ValueError:
        logger.warning(
            f"network_import_view: rejected path outside import dir: {filepath!r}"
        )
        return JsonResponse(
            {'error': f'filepath must be inside the configured import directory'},
            status=400,
        )

    if not resolved.exists():
        return JsonResponse({'error': f'File not found: {resolved}'}, status=404)

    from collectors.network_collector import NetworkCollector
    config = {'project_root': str(settings.BASE_DIR)}
    nc = NetworkCollector(config)
    count = nc.import_pcap(str(resolved))
    return JsonResponse({'message': f'Imported {count} records from {resolved.name}', 'count': count})


# ---------------------------------------------------------------------------
# Alert & Risk Assessment API Endpoints
# ---------------------------------------------------------------------------

@login_not_required
def alerts_view(request):
    """GET /api/alerts/?status=&severity= -- list SecurityAlerts."""
    auth_err = _require_auth(request)
    if auth_err:
        return auth_err

    from database_app.models import SecurityAlert
    qs = SecurityAlert.objects.all().order_by('-timestamp')
    if request.GET.get('status'):
        qs = qs.filter(status=request.GET['status'])
    if request.GET.get('severity'):
        qs = qs.filter(severity=request.GET['severity'])
    alerts = list(qs[:100])
    return JsonResponse({
        'results': [
            {
                'alert_id': a.alert_id,
                'alert_type': a.alert_type,
                'detector': a.detector,
                'severity': a.severity,
                'reason': a.reason,
                'affected_asset': a.affected_asset,
                'status': a.status,
                'linked_event_ids': a.linked_event_ids,
                'linked_evidence_ids': a.linked_evidence_ids,
                'timestamp': a.timestamp.isoformat(),
                'reviewed_by': a.reviewed_by,
            }
            for a in alerts
        ]
    })


@login_not_required
@require_http_methods(['POST'])
def alert_review_api(request, alert_id: str):
    """POST /api/alerts/<alert_id>/review/ {status, reviewed_by} -- review an alert."""
    auth_err = _require_auth(request)
    if auth_err:
        return auth_err

    from django.utils import timezone as dj_tz
    from database_app.models import AuditLog, SecurityAlert

    try:
        body = json.loads(request.body)
    except Exception:
        return JsonResponse({'error': 'Invalid JSON'}, status=400)

    alert = SecurityAlert.objects.filter(alert_id=alert_id).first()
    if not alert:
        return JsonResponse({'error': 'Alert not found'}, status=404)

    new_status = body.get('status', '')
    reviewer = (body.get('reviewed_by') or 'api_user').strip()
    if new_status not in ('under_investigation', 'escalated', 'dismissed', 'resolved'):
        return JsonResponse({'error': 'Invalid status'}, status=400)

    alert.status = new_status
    alert.reviewed_by = reviewer
    alert.reviewed_at = dj_tz.now()
    alert.save(update_fields=['status', 'reviewed_by', 'reviewed_at'])
    AuditLog.objects.create(
        actor=reviewer, action='api_alert_review', target=alert.alert_id,
        detail={'status': new_status},
    )
    return JsonResponse({'alert_id': alert.alert_id, 'status': alert.status, 'reviewed_by': reviewer})


@login_not_required
def risks_view(request):
    """GET /api/risks/ -- list RiskAssessment indicators."""
    auth_err = _require_auth(request)
    if auth_err:
        return auth_err

    from database_app.models import RiskAssessment
    risks = list(RiskAssessment.objects.all().order_by('-created_at')[:100])
    return JsonResponse({
        'results': [
            {
                'id': r.id,
                'asset': r.asset,
                'detector': r.detector,
                'score': r.score,
                'level': r.level,
                'factors': r.factors,
                'linked_evidence_ids': r.linked_evidence_ids,
                'limitation_note': r.limitation_note,
                'created_at': r.created_at.isoformat(),
            }
            for r in risks
        ]
    })
