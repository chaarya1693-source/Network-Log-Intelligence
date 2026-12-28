"""
dashboard/views.py — Django web dashboard views for all 9 pages.
Real DB data only. Never fabricates events.
"""
import csv
import logging
from datetime import datetime

from django.contrib import messages
from django.contrib.auth import authenticate, login, logout
from django.contrib.auth.decorators import login_not_required
from django.http import HttpResponse, JsonResponse
from django.shortcuts import render, redirect
from django.utils.http import url_has_allowed_host_and_scheme
from django.views.decorators.debug import sensitive_post_parameters
from django.views.decorators.http import require_http_methods, require_POST

logger = logging.getLogger('collectors')


@login_not_required
@sensitive_post_parameters('password')
def login_view(request):
    """/login/ -- Session sign-in backed by Django auth + django-axes lockout."""
    raw_next = (request.POST.get('next') or request.GET.get('next') or '').strip()
    safe_next = (
        raw_next
        if raw_next and url_has_allowed_host_and_scheme(
            raw_next,
            allowed_hosts={request.get_host()},
            require_https=request.is_secure(),
        )
        else ''
    )

    if request.user.is_authenticated:
        return redirect(safe_next or 'overview')

    error_message = ''
    is_ajax = request.headers.get('X-Requested-With') == 'XMLHttpRequest'
    if request.method == 'POST':
        username = (request.POST.get('username') or '').strip()
        password = request.POST.get('password') or ''
        user = authenticate(request=request, username=username, password=password)
        if user is not None:
            login(request, user)
            target = safe_next or '/'
            if is_ajax:
                return JsonResponse({'ok': True, 'redirect_url': target})
            return redirect(safe_next or 'overview')
        error_message = 'Invalid username or password.'
        if is_ajax:
            return JsonResponse({
                'ok': False,
                'error': 'UNAUTHORIZED ACCESS // CREDENTIAL SIGNATURE REJECTED',
            }, status=401)

    return render(request, 'dashboard/login.html', {
        'error_message': error_message,
        'next_url': safe_next,
    })


@login_not_required
@require_POST
def logout_view(request):
    """/logout/ -- POST-only logout that clears the user session."""
    logout(request)
    return redirect('login')

EVENT_TYPES = [
    'usb_connected', 'usb_disconnected', 'file_created', 'file_modified',
    'file_moved', 'file_download_observed', 'file_deleted',
    'network_packet', 'network_flow',
]


def _get_event_counts():
    from database_app.models import Event
    from django.db.models import Count
    counts = {et: 0 for et in EVENT_TYPES}
    db_counts = dict(
        Event.objects.values('event_type').annotate(c=Count('id')).values_list('event_type', 'c')
    )
    counts.update(db_counts)
    counts['usb_total'] = counts.get('usb_connected', 0) + counts.get('usb_disconnected', 0)
    counts['file_total'] = (
        counts.get('file_created', 0) +
        counts.get('file_download_observed', 0) +
        counts.get('file_deleted', 0)
    )
    counts['network_total'] = counts.get('network_packet', 0) + counts.get('network_flow', 0)
    return counts


def _build_24h_activity_series():
    """Return (chart_labels, chart_data) in the active Django timezone for the last 24 hours."""
    from datetime import timedelta
    from database_app.models import Event
    from django.db.models import Count
    from django.db.models.functions import TruncHour
    from django.utils import timezone

    tz = timezone.get_current_timezone()
    now_local = timezone.now().astimezone(tz)
    since_local = (now_local - timedelta(hours=23)).replace(minute=0, second=0, microsecond=0)

    hourly_qs = (
        Event.objects.filter(event_timestamp__gte=since_local)
        .annotate(hour=TruncHour('event_timestamp'))
        .values('hour')
        .annotate(c=Count('id'))
        .order_by('hour')
    )
    hourly_map = {}
    for row in hourly_qs:
        h = row.get('hour')
        if h is None:
            continue
        h_local = h.astimezone(tz) if timezone.is_aware(h) else timezone.make_aware(h, tz)
        hourly_map[h_local.strftime('%Y-%m-%d %H:00')] = row['c']

    chart_labels = []
    chart_data = []
    for i in range(24):
        bucket = since_local + timedelta(hours=i)
        key = bucket.strftime('%Y-%m-%d %H:00')
        chart_labels.append(bucket.strftime('%H:00'))
        chart_data.append(hourly_map.get(key, 0))
    return chart_labels, chart_data


def overview(request):
    """/ — Overview dashboard with summary statistics."""
    import json
    from database_app.models import Event, EvidenceFile, CollectorRun, SecurityAlert

    counts = _get_event_counts()
    recent_events = Event.objects.select_related('device').order_by('-event_timestamp')[:10]
    total_events = Event.objects.count()
    total_evidence = EvidenceFile.objects.count()
    open_alerts = SecurityAlert.objects.filter(status__in=['open', 'UNDER_REVIEW', 'under_investigation']).count()
    collector_runs = CollectorRun.objects.order_by('-start_time')[:5]
    chart_labels, chart_data = _build_24h_activity_series()

    return render(request, 'dashboard/overview.html', {
        'counts': counts,
        'recent_events': recent_events,
        'total_events': total_events,
        'total_evidence': total_evidence,
        'open_alerts': open_alerts,
        'collector_runs': collector_runs,
        'event_types': EVENT_TYPES,
        'chart_labels_json': json.dumps(chart_labels),
        'chart_data_json': json.dumps(chart_data),
        'page': 'overview',
        'page_name': 'overview',
    })


def network_activity(request):
    """/network/ — Network flows & packet events, with MAC/IP device search."""
    from database_app.models import Event, NetworkFlow
    from devices.resolver import flows_for

    page = max(1, int(request.GET.get('page', 1)))
    per_page = 25
    search = request.GET.get('search', '')
    device_query = (request.GET.get('device') or '').strip()

    if device_query:
        flows_qs = flows_for(device_query).select_related('device', 'evidence')
    else:
        flows_qs = NetworkFlow.objects.select_related('device', 'evidence').order_by('-flow_start')
        if search:
            from django.db.models import Q
            flows_qs = flows_qs.filter(
                Q(src_ip__icontains=search)
                | Q(dst_ip__icontains=search)
                | Q(protocol__icontains=search)
                | Q(dns_queries__icontains=search)
                | Q(tls_sni__icontains=search)
                | Q(http_metadata__icontains=search)
            )

    qs = Event.objects.filter(
        event_type__in=['network_packet', 'network_flow']
    ).select_related('device', 'evidence').order_by('-event_timestamp')
    if search:
        qs = qs.filter(description__icontains=search)
    if device_query:
        matched_flow_ids = list(flows_qs.values_list('flow_id', flat=True)[:200])
        qs = qs.filter(metadata__network_flow_id__in=matched_flow_ids) | qs.filter(device__identifiers__value__iexact=device_query)
        qs = qs.distinct()

    total = qs.count()
    offset = (page - 1) * per_page
    events = qs[offset:offset + per_page]
    total_pages = max(1, (total + per_page - 1) // per_page)
    return render(request, 'dashboard/network.html', {
        'events': events,
        'flows': list(flows_qs[:50]),
        'total': total,
        'page': page,
        'total_pages': total_pages,
        'search': search,
        'device_query': device_query,
        'page_name': 'network',
    })


def _is_wireless_usb_device(device_id: str, name: str, description: str = '') -> bool:
    """Exclude wireless/Bluetooth and inbuilt internal USB devices from the external USB tab."""
    hay = f"{device_id or ''} {name or ''} {description or ''}".lower()
    excluded_tokens = (
        'bluetooth', 'wireless', 'wi-fi', 'wifi', 'wlan', '802.11', 'radio',
        'integrated webcam', 'camera dfu', 'camera dfj',
        'usb composite device', 'usb input device',
    )
    return any(tok in hay for tok in excluded_tokens)


def _build_usb_dashboard_data(event_filter: str = '', search_query: str = '') -> dict:
    """Build real DB data for /usb/ and /usb/live-summary/ (wired USB devices only)."""
    from database_app.models import Device, Event, SecurityAlert
    from django.db.models import Count, Q

    usb_types = ['usb', 'usb_storage', 'pen_drive', 'external_hdd', 'usb_device']
    devices_qs = Device.objects.filter(
        Q(device_type__in=usb_types)
        | Q(events__event_type__in=['usb_connected', 'usb_disconnected'])
    ).distinct().annotate(event_count=Count('events')).order_by('-last_seen')

    all_devices = []
    excluded_device_ids = set()
    for d in devices_qs:
        meta = d.metadata if isinstance(d.metadata, dict) else {}
        dev_name = meta.get('device_name') or d.description or d.device_id
        if _is_wireless_usb_device(d.device_id, dev_name, d.description):
            excluded_device_ids.add(d.device_id)
            continue
        all_devices.append(d)
    device_rows = []
    connected_count = 0
    disconnected_count = 0
    unknown_unauth_count = 0

    for d in all_devices:
        meta = d.metadata if isinstance(d.metadata, dict) else {}
        conn_status = meta.get('connection_status') or 'disconnected'
        classification = meta.get('classification') or 'Unknown Device'
        if conn_status == 'connected':
            connected_count += 1
        else:
            disconnected_count += 1
        if classification in ('Unknown Device', 'Unauthorized Device', 'Suspicious Activity'):
            unknown_unauth_count += 1

        dev_name = meta.get('device_name') or d.description or d.device_id
        manufacturer = meta.get('manufacturer') or ''
        serial = meta.get('serial_number') or ''
        hw_id = meta.get('hardware_id') or d.device_id

        if search_query:
            q_low = search_query.lower()
            hay = f"{d.device_id} {dev_name} {manufacturer} {serial} {d.vendor_id} {d.product_id} {classification}".lower()
            if q_low not in hay:
                continue

        device_rows.append({
            'device_id': d.device_id,
            'device_name': dev_name,
            'manufacturer': manufacturer,
            'device_type': d.device_type,
            'vendor_id': d.vendor_id,
            'product_id': d.product_id,
            'serial_number': serial,
            'hardware_id': hw_id,
            'connection_status': conn_status,
            'classification': classification,
            'first_seen': d.first_seen.isoformat() if d.first_seen else None,
            'last_seen': d.last_seen.isoformat() if d.last_seen else None,
            'last_connected_at': meta.get('last_connected_at'),
            'last_disconnected_at': meta.get('last_disconnected_at'),
            'event_count': getattr(d, 'event_count', 0),
        })

    ev_qs = Event.objects.filter(
        event_type__in=['usb_connected', 'usb_disconnected']
    ).select_related('device').order_by('-event_timestamp')
    if event_filter in ('usb_connected', 'usb_disconnected'):
        ev_qs = ev_qs.filter(event_type=event_filter)
    if search_query:
        ev_qs = ev_qs.filter(
            Q(description__icontains=search_query)
            | Q(device__device_id__icontains=search_query)
            | Q(source__icontains=search_query)
        )

    live_events = []
    for ev in ev_qs[:100]:
        meta = ev.metadata if isinstance(ev.metadata, dict) else {}
        d_meta = (ev.device.metadata if ev.device and isinstance(ev.device.metadata, dict) else {})
        dev_id_str = ev.device.device_id if ev.device else ''
        dev_name = meta.get('device_name') or d_meta.get('device_name') or (ev.device.description if ev.device else '') or 'USB Device'
        if dev_id_str in excluded_device_ids or _is_wireless_usb_device(dev_id_str, dev_name, ev.description):
            continue
        live_events.append({
            'event_id': ev.event_id,
            'timestamp': ev.event_timestamp.isoformat() if ev.event_timestamp else None,
            'device_id': dev_id_str or '—',
            'device_name': dev_name,
            'manufacturer': meta.get('manufacturer') or d_meta.get('manufacturer') or '',
            'vendor_id': ev.device.vendor_id if ev.device else '',
            'product_id': ev.device.product_id if ev.device else '',
            'event_type': ev.event_type,
            'device_status': meta.get('connection_status') or ('connected' if ev.event_type == 'usb_connected' else 'disconnected'),
            'classification': meta.get('classification') or d_meta.get('classification') or 'Unknown Device',
            'duration_seconds': meta.get('connection_duration_seconds'),
            'description': ev.description,
        })
        if len(live_events) >= 50:
            break

    alerts_qs = SecurityAlert.objects.filter(alert_type='USB_POLICY_ALERT').order_by('-timestamp')[:30]
    alerts = []
    for a in alerts_qs:
        m = a.metrics if isinstance(a.metrics, dict) else {}
        if a.affected_asset in excluded_device_ids or _is_wireless_usb_device(a.affected_asset, a.reason):
            continue
        alerts.append({
            'alert_id': a.alert_id,
            'severity': a.severity,
            'affected_asset': a.affected_asset,
            'classification': m.get('classification', 'Unknown Device'),
            'reason': a.reason,
            'status': a.status,
            'timestamp': a.timestamp.isoformat() if a.timestamp else None,
        })

    return {
        'overview': {
            'total_devices': len(all_devices),
            'connected_devices': connected_count,
            'previously_detected': disconnected_count,
            'unknown_or_unauthorized': unknown_unauth_count,
        },
        'live_events': live_events,
        'devices': device_rows,
        'alerts': alerts,
        'timeline': live_events[:30],
    }


def usb_activity(request):
    """/usb/ — USB Device Forensics & Monitoring Dashboard."""
    event_filter = (request.GET.get('type') or '').strip()
    search_query = (request.GET.get('q') or '').strip()
    data = _build_usb_dashboard_data(event_filter=event_filter, search_query=search_query)
    return render(request, 'dashboard/usb.html', {
        'overview': data['overview'],
        'events': data['live_events'],
        'devices': data['devices'],
        'alerts': data['alerts'],
        'timeline': data['timeline'],
        'event_filter': event_filter,
        'search_query': search_query,
        'page_name': 'usb',
    })


def usb_live_summary(request):
    """GET /usb/live-summary/ — Lightweight JSON feed for 2.5s USB dashboard polling."""
    event_filter = (request.GET.get('type') or '').strip()
    search_query = (request.GET.get('q') or '').strip()
    return JsonResponse(_build_usb_dashboard_data(event_filter=event_filter, search_query=search_query))


def file_activity(request):
    """/files/ — Recent local file monitoring events (Downloaded/Created and Deleted)."""
    from datetime import timedelta
    from django.db.models import F
    from django.utils import timezone
    from database_app.models import Event

    page = max(1, int(request.GET.get('page', 1)))
    per_page = 25
    allowed_types = ['file_download_observed', 'file_created', 'file_deleted']
    event_filter = request.GET.get('type', '')
    window = (request.GET.get('window') or '24h').strip().lower()
    if window not in ('1h', '24h', '7d', 'all'):
        window = '24h'
    search = request.GET.get('search', '')

    base_qs = Event.objects.filter(event_type__in=allowed_types).select_related('evidence', 'device').order_by(
        F('event_timestamp').desc(nulls_last=True),
        '-collection_timestamp',
        '-id',
    )
    now = timezone.now()
    if window == '1h':
        base_qs = base_qs.filter(event_timestamp__gte=now - timedelta(hours=1))
    elif window == '24h':
        base_qs = base_qs.filter(event_timestamp__gte=now - timedelta(hours=24))
    elif window == '7d':
        base_qs = base_qs.filter(event_timestamp__gte=now - timedelta(days=7))

    qs = base_qs
    if event_filter == 'downloaded':
        qs = qs.filter(event_type__in=['file_download_observed', 'file_created'])
    elif event_filter in allowed_types:
        qs = qs.filter(event_type=event_filter)
    if search:
        qs = qs.filter(description__icontains=search)

    total = qs.count()
    offset = (page - 1) * per_page
    events = qs[offset:offset + per_page]
    total_pages = max(1, (total + per_page - 1) // per_page)
    return render(request, 'dashboard/files.html', {
        'events': events, 'total': total, 'page': page,
        'total_pages': total_pages, 'window': window,
        'event_filter': event_filter, 'search': search,
        'page_name': 'files',
    })


def timeline(request):
    """/timeline/ — Unified timeline with all event types, filters (type/date/device/severity), pagination, CSV export."""
    from database_app.models import Event
    page = max(1, int(request.GET.get('page', 1)))
    per_page = 25
    event_type = request.GET.get('type', '')
    source = request.GET.get('source', '')
    device_filter = request.GET.get('device', '')
    severity_filter = request.GET.get('severity', '')
    start_dt_str = request.GET.get('start', '')
    end_dt_str = request.GET.get('end', '')
    search = request.GET.get('search', '')

    qs = Event.objects.select_related('device', 'evidence').order_by('-event_timestamp')
    if event_type:
        qs = qs.filter(event_type=event_type)
    if source:
        qs = qs.filter(source__icontains=source)
    if device_filter:
        qs = qs.filter(device__device_id__icontains=device_filter)
    if severity_filter:
        qs = qs.filter(validation_status=severity_filter)
    if start_dt_str:
        try:
            qs = qs.filter(event_timestamp__gte=datetime.fromisoformat(start_dt_str))
        except ValueError:
            pass
    if end_dt_str:
        try:
            qs = qs.filter(event_timestamp__lte=datetime.fromisoformat(end_dt_str))
        except ValueError:
            pass
    if search:
        qs = qs.filter(description__icontains=search)

    total = qs.count()
    offset = (page - 1) * per_page
    events = qs[offset:offset + per_page]
    total_pages = max(1, (total + per_page - 1) // per_page)

    return render(request, 'dashboard/timeline.html', {
        'events': events, 'total': total, 'page': page,
        'total_pages': total_pages, 'event_types': EVENT_TYPES,
        'event_type': event_type, 'source': source,
        'device_filter': device_filter, 'severity_filter': severity_filter,
        'start_dt': start_dt_str, 'end_dt': end_dt_str, 'search': search,
        'page_name': 'timeline',
    })


def evidence_management(request):
    """/evidence/ — Evidence chain of custody management."""
    from database_app.models import EvidenceFile
    page = max(1, int(request.GET.get('page', 1)))
    per_page = 25
    qs = EvidenceFile.objects.all().order_by('-acquisition_timestamp')
    total = qs.count()
    offset = (page - 1) * per_page
    evidence = qs[offset:offset + per_page]
    total_pages = max(1, (total + per_page - 1) // per_page)
    return render(request, 'dashboard/evidence.html', {
        'evidence': evidence, 'total': total, 'page': page,
        'total_pages': total_pages, 'page_name': 'evidence',
    })


def verify_evidence(request, evidence_id: str):
    """/evidence/verify/<id>/ — Verify SHA-256 integrity of evidence file."""
    from database.repositories import EvidenceRepository
    result = EvidenceRepository.verify_integrity(evidence_id)
    if request.headers.get('Accept') == 'application/json':
        return JsonResponse(result)
    # For web: redirect back with flash message
    if result.get('verified'):
        messages.success(request, f"✓ Integrity verified: {evidence_id}")
    else:
        messages.error(request, f"✗ Integrity check failed: {result.get('error', 'Hash mismatch')}")
    return redirect('evidence')


def collectors_management(request):
    """/collectors/ — Collector status and run history."""
    from database_app.models import CollectorRun
    runs = CollectorRun.objects.order_by('-start_time')[:20]
    collector_names = ['USBCollector', 'FileCollector', 'NetworkCollector']
    return render(request, 'dashboard/collectors.html', {
        'runs': runs,
        'collectors': collector_names,
        'page_name': 'collectors',
    })


def reports(request):
    """/reports/ — Generate and export live reports."""
    import json
    from database_app.models import Event

    counts = _get_event_counts()
    total = Event.objects.count()
    meta_map = {
        'usb_connected': ('USB Connected', '#10B981', 'bi-usb-plug-fill'),
        'usb_disconnected': ('USB Disconnected', '#EF4444', 'bi-usb-drive'),
        'file_created': ('File Created', '#3B82F6', 'bi-file-earmark-plus'),
        'file_modified': ('File Modified', '#F59E0B', 'bi-file-earmark-diff'),
        'file_moved': ('File Moved', '#8B5CF6', 'bi-arrow-left-right'),
        'file_download_observed': ('File Downloaded', '#06B6D4', 'bi-download'),
        'file_deleted': ('File Deleted', '#F43F5E', 'bi-trash3'),
        'network_packet': ('Network Packet', '#00D4FF', 'bi-diagram-3'),
        'network_flow': ('Network Flow', '#A855F7', 'bi-wifi'),
    }
    type_stats = []
    for et in EVENT_TYPES:
        cnt = counts.get(et, 0)
        label, color, icon = meta_map.get(et, (et.replace('_', ' ').title(), '#00D4FF', 'bi-activity'))
        pct = round((cnt / total) * 100.0, 1) if total > 0 else 0.0
        type_stats.append({
            'type': et,
            'label': label,
            'color': color,
            'icon': icon,
            'count': cnt,
            'pct': pct,
        })
    chart_labels, chart_data = _build_24h_activity_series()
    return render(request, 'dashboard/reports.html', {
        'counts': counts,
        'total': total,
        'event_types': EVENT_TYPES,
        'type_stats': type_stats,
        'chart_labels_json': json.dumps(chart_labels),
        'chart_data_json': json.dumps(chart_data),
        'page_name': 'reports',
    })


def export_csv(request):
    """/reports/export/ — Download events as CSV."""
    from database_app.models import Event
    event_type = request.GET.get('type', '')
    source_filter = request.GET.get('source', '')
    qs = Event.objects.order_by('-event_timestamp')
    if event_type:
        qs = qs.filter(event_type=event_type)
    if source_filter:
        qs = qs.filter(source=source_filter)

    response = HttpResponse(content_type='text/csv')
    response['Content-Disposition'] = 'attachment; filename="forensics_events.csv"'
    writer = csv.writer(response)
    writer.writerow(['event_id', 'event_timestamp', 'event_type', 'source',
                     'description', 'validation_status', 'collector_name', 'device_id'])
    for ev in qs[:10000]:
        writer.writerow([
            ev.event_id,
            ev.event_timestamp.isoformat(),
            ev.event_type,
            ev.source,
            ev.description,
            ev.validation_status,
            ev.collector_name,
            ev.device.device_id if ev.device else '',
        ])
    return response


# ---------------------------------------------------------------------------
# Evidence Detail View
# ---------------------------------------------------------------------------

def evidence_detail(request, evidence_id: str):
    """/evidence/<evidence_id>/ -- Evidence detail with hashes and custody log."""
    from django.shortcuts import get_object_or_404
    from database_app.models import EvidenceFile

    ev = get_object_or_404(EvidenceFile, evidence_id=evidence_id)
    custody = ev.custody_entries.all().order_by('timestamp')
    hash_records = ev.hash_records.all().order_by('-verified_at')[:20]
    return render(request, 'dashboard/evidence_detail.html', {
        'ev': ev,
        'custody': custody,
        'hash_records': hash_records,
        'page_name': 'evidence',
    })


# ---------------------------------------------------------------------------
# AI Analysis & Risk Review Views
# ---------------------------------------------------------------------------

def ai_analysis(request):
    """/ai/ -- Model versions, AI predictions, risk assessments, device health, and security alerts."""
    from database_app.models import (
        AIPrediction,
        Device,
        EvidenceFile,
        ModelVersion,
        RiskAssessment,
        SecurityAlert,
    )

    all_models_qs = ModelVersion.objects.all().order_by('-trained_at')
    total_model_rows = all_models_qs.count()
    # Deduplicate to 1 latest row per base model family (preferring @_global)
    best_by_family = {}
    for mv in all_models_qs:
        family = mv.model_name.split('@', 1)[0]
        is_global = mv.model_name.endswith('@_global')
        prev = best_by_family.get(family)
        if prev is None:
            best_by_family[family] = (is_global, mv)
        elif is_global and not prev[0]:
            best_by_family[family] = (True, mv)
    models = [pair[1] for pair in best_by_family.values()]
    from django.db.models import Q
    net_pred_filter = Q(flow__isnull=False) & (Q(flow__device__isnull=True) | Q(flow__device__device_type='network_host'))
    predictions = AIPrediction.objects.filter(net_pred_filter).select_related('event', 'flow', 'model_version').order_by('-created_at')[:50]
    risks = RiskAssessment.objects.all().order_by('-created_at')[:30]
    alerts = list(SecurityAlert.objects.all().order_by('-timestamp')[:50])
    devices = Device.objects.filter(device_type='network_host').prefetch_related('identifiers').order_by('health_score', '-last_seen')[:30]

    # Resolve linked_evidence_ids (EVD-... strings or integer PKs) to EvidenceFile objects
    ev_str_ids = set()
    ev_int_ids = set()
    for a in alerts:
        for eid in (a.linked_evidence_ids or []):
            if isinstance(eid, str) and eid.startswith('EVD-'):
                ev_str_ids.add(eid)
            elif isinstance(eid, int):
                ev_int_ids.add(eid)
    ev_by_key = {}
    if ev_str_ids:
        for evf in EvidenceFile.objects.filter(evidence_id__in=ev_str_ids):
            ev_by_key[evf.evidence_id] = evf
    if ev_int_ids:
        for evf in EvidenceFile.objects.filter(id__in=ev_int_ids):
            ev_by_key[evf.id] = evf
    for a in alerts:
        a.resolved_evidence = [ev_by_key[eid] for eid in (a.linked_evidence_ids or []) if eid in ev_by_key]

    return render(request, 'dashboard/ai.html', {
        'models': models,
        'total_model_rows': total_model_rows,
        'predictions': predictions,
        'risks': risks,
        'alerts': alerts,
        'devices': devices,
        'page_name': 'ai',
    })


def live_summary(request):
    """GET /live-summary/ -- Lightweight JSON feed for 5-second dashboard polling."""
    from database_app.models import (
        AIPrediction,
        Device,
        Event,
        EvidenceFile,
        NetworkFlow,
        SecurityAlert,
    )

    try:
        limit = max(1, min(1000, int(request.GET.get('limit', 200))))
    except (TypeError, ValueError):
        limit = 200
    try:
        after_flow_id = int(request.GET.get('after_flow_id', 0) or 0)
    except (TypeError, ValueError):
        after_flow_id = 0
    try:
        after_pred_id = int(request.GET.get('after_pred_id', 0) or 0)
    except (TypeError, ValueError):
        after_pred_id = 0

    counts = _get_event_counts()
    devices = []
    for d in Device.objects.filter(device_type='network_host').prefetch_related('identifiers').order_by('health_score', '-last_seen')[:30]:
        devices.append({
            'device_id': d.device_id,
            'device_name': d.description or d.device_id,
            'device_type': d.device_type,
            'health_score': round(float(d.health_score), 1),
            'last_seen': d.last_seen.isoformat() if d.last_seen else None,
            'identifiers': [{'kind': i.kind, 'value': i.value} for i in d.identifiers.all()],
        })

    from django.db.models import Q
    net_pred_filter = Q(flow__isnull=False) & (Q(flow__device__isnull=True) | Q(flow__device__device_type='network_host'))
    pred_qs = AIPrediction.objects.filter(net_pred_filter).select_related('flow', 'event', 'model_version')
    if after_pred_id > 0:
        pred_qs = pred_qs.filter(id__gt=after_pred_id).order_by('-id')[:limit]
    else:
        pred_qs = pred_qs.order_by('-id')[:limit]

    latest_scores = []
    for p in pred_qs:
        expl = p.explanation if isinstance(p.explanation, dict) else {}
        flow_obj = p.flow
        ev_meta = p.event.metadata if (p.event and isinstance(p.event.metadata, dict)) else {}
        src_ip = (
            flow_obj.src_ip if flow_obj
            else ev_meta.get('src_ip') or expl.get('device_id', '')
        )
        dst_ip = (
            flow_obj.dst_ip if flow_obj
            else ev_meta.get('dst_ip', '')
        )
        top_feats = expl.get('top_features')
        if isinstance(top_feats, dict):
            feat_names = [str(k) for k in list(top_feats.keys())[:2]]
        elif isinstance(top_feats, list):
            feat_names = [
                f['feature'] if isinstance(f, dict) else str(f)
                for f in top_feats[:2]
            ]
        else:
            feat_names = []
        threat_cat = expl.get('threat_category') or (
            ', '.join(feat_names)
            if feat_names else ('Baseline Normal' if p.label == 'NORMAL' else 'Behavioral Anomaly')
        )
        score_val = float(p.score)
        if score_val >= 98.0:
            sev = 'high'
        elif score_val >= 75.0 or p.label == 'SUSPICIOUS':
            sev = 'medium'
        else:
            sev = 'low'
        latest_scores.append({
            'id': p.id,
            'prediction_id': p.prediction_id,
            'model_name': p.model_version.model_name if p.model_version else p.model_name,
            'score': round(float(p.score), 2),
            'label': p.label,
            'result': 'Anomaly' if p.label == 'SUSPICIOUS' else 'Normal',
            'severity': sev,
            'threat_category': threat_cat,
            'src_ip': src_ip,
            'dst_ip': dst_ip,
            'device_id': expl.get('device_id', ''),
            'per_model_percentile': expl.get('per_model_percentile', {}),
            'reason': expl.get('reason', ''),
            'source_flow_ids': expl.get('source_flow_ids', []),
            'source_event_ids': expl.get('source_event_ids', []),
            'created_at': p.created_at.isoformat() if p.created_at else None,
        })

    alerts_qs = list(SecurityAlert.objects.order_by('-timestamp')[:20])
    ev_str_ids = {
        eid for a in alerts_qs for eid in (a.linked_evidence_ids or [])
        if isinstance(eid, str) and eid.startswith('EVD-')
    }
    ev_int_ids = {
        eid for a in alerts_qs for eid in (a.linked_evidence_ids or [])
        if isinstance(eid, int)
    }
    ev_map = {}
    if ev_str_ids:
        for evf in EvidenceFile.objects.filter(evidence_id__in=ev_str_ids):
            ev_map[evf.evidence_id] = evf.evidence_id
    if ev_int_ids:
        for evf in EvidenceFile.objects.filter(id__in=ev_int_ids):
            ev_map[evf.id] = evf.evidence_id

    alerts = []
    for a in alerts_qs:
        metrics = a.metrics if isinstance(a.metrics, dict) else {}
        alerts.append({
            'alert_id': a.alert_id,
            'alert_type': a.alert_type,
            'detector': a.detector,
            'severity': a.severity,
            'status': a.status,
            'affected_asset': a.affected_asset,
            'reason': a.reason,
            'source_flow_ids': metrics.get('source_flow_ids', []),
            'window_features': metrics.get('features', {}),
            'linked_event_ids': a.linked_event_ids or [],
            'linked_evidence_ids': [ev_map.get(eid, str(eid)) for eid in (a.linked_evidence_ids or [])],
            'timestamp': a.timestamp.isoformat() if a.timestamp else None,
        })

    flow_qs = NetworkFlow.objects.select_related('device')
    if after_flow_id > 0:
        flow_qs = flow_qs.filter(id__gt=after_flow_id).order_by('-id')[:limit]
    else:
        flow_qs = flow_qs.order_by('-id')[:limit]

    recent_flows = []
    for f in flow_qs:
        recent_flows.append({
            'id': f.id,
            'flow_id': f.flow_id,
            'device_id': f.device.device_id if f.device else '',
            'device_name': (f.device.description or f.device.device_id) if f.device else '',
            'src_ip': f.src_ip,
            'dst_ip': f.dst_ip,
            'src_port': f.src_port,
            'dst_port': f.dst_port,
            'protocol': f.protocol,
            'duration_seconds': round(float(f.duration_seconds or 0.0), 3),
            'state': f.state or '',
            'packets_fwd': f.packets_fwd,
            'packets_bwd': f.packets_bwd,
            'bytes_fwd': f.bytes_fwd,
            'bytes_bwd': f.bytes_bwd,
            'flow_start': f.flow_start.isoformat() if f.flow_start else None,
        })

    chart_labels, chart_data = _build_24h_activity_series()
    return JsonResponse({
        'counts': counts,
        'total_events': Event.objects.count(),
        'total_evidence': EvidenceFile.objects.count(),
        'total_flows': NetworkFlow.objects.count(),
        'total_predictions': AIPrediction.objects.count(),
        'open_alerts': SecurityAlert.objects.filter(status__in=['open', 'UNDER_REVIEW', 'under_investigation']).count(),
        'chart_labels': chart_labels,
        'chart_data': chart_data,
        'devices': devices,
        'latest_scores': latest_scores,
        'alerts': alerts,
        'recent_flows': recent_flows,
    })


def live_monitor(request):
    """/live-monitor/ -- Dedicated cyber-HUD view for side-by-side live network & AI detection."""
    return render(request, 'dashboard/live_monitor.html', {
        'page_name': 'live_monitor',
    })


@require_http_methods(['POST'])
def alert_review(request, alert_id: str):
    """/ai/alerts/<alert_id>/review/ -- Dismiss, investigate, or escalate a SecurityAlert."""
    from django.shortcuts import get_object_or_404
    from django.utils import timezone as dj_tz
    from database_app.models import SecurityAlert

    alert = get_object_or_404(SecurityAlert, alert_id=alert_id)
    new_status = request.POST.get('status', '')
    reviewer = (request.POST.get('reviewed_by') or 'investigator').strip()
    if new_status in ('under_investigation', 'escalated', 'dismissed', 'resolved'):
        alert.status = new_status
        alert.reviewed_by = reviewer
        alert.reviewed_at = dj_tz.now()
        alert.save(update_fields=['status', 'reviewed_by', 'reviewed_at'])
        messages.success(request, f"Alert {alert.alert_id} marked {new_status} by {reviewer}.")
    else:
        messages.error(request, f"Invalid status: {new_status!r}")
    return redirect('ai_analysis')


@require_http_methods(['POST'])
def prediction_review(request, prediction_id: str):
    """/ai/predictions/<prediction_id>/review/ -- Confirm, dismiss, or escalate an AIPrediction."""
    from django.shortcuts import get_object_or_404
    from django.utils import timezone as dj_tz
    from database_app.models import AIPrediction

    pred = get_object_or_404(AIPrediction, prediction_id=prediction_id)
    new_status = request.POST.get('status', '')
    reviewer = (
        request.user.username
        if request.user.is_authenticated
        else (request.POST.get('reviewed_by') or 'investigator').strip()
    )
    if new_status in ('confirmed', 'dismissed', 'escalated'):
        pred.status = new_status
        pred.reviewed_by = reviewer
        pred.reviewed_at = dj_tz.now()
        pred.save(update_fields=['status', 'reviewed_by', 'reviewed_at'])
        label_txt = 'marked normal (dismissed)' if new_status == 'dismissed' else f'marked {new_status}'
        messages.success(request, f"Prediction {pred.prediction_id} {label_txt} by {reviewer}.")
    else:
        messages.error(request, f"Invalid status: {new_status!r}")
    raw_next = (request.POST.get('next') or '').strip()
    if raw_next and url_has_allowed_host_and_scheme(
        raw_next, allowed_hosts={request.get_host()}, require_https=request.is_secure()
    ):
        return redirect(raw_next)
    return redirect('ai_analysis')


def anomalous_events(request):
    """
    /anomalies/ -- Dedicated tab listing anomalous network events with
    plain-English explanations, understandable tags, anomaly category, and
    high-weightage prioritization for DoS/DDoS and attack indicators.
    Real DB records only; never fabricates data.
    """
    from django.core.paginator import Paginator
    from database_app.models import AIPrediction
    from ml.anomaly_classifier import ANOMALY_TYPES, classify_anomaly

    type_filter = (request.GET.get('type') or '').strip()
    severity_filter = (request.GET.get('severity') or '').strip().lower()
    device_query = (request.GET.get('device') or '').strip()
    sort_by = (request.GET.get('sort') or 'priority').strip().lower()
    include_idle = request.GET.get('include_idle') == '1'
    show_dismissed = request.GET.get('show_dismissed') == '1'

    qs = (
        AIPrediction.objects.filter(label='SUSPICIOUS')
        .select_related('flow', 'event')
        .order_by('-created_at')
    )
    if not show_dismissed:
        qs = qs.exclude(status='dismissed')

    records = []
    dos_count = 0
    high_count = 0
    attack_count = 0
    affected_devices = set()
    type_counts = {}

    for pred in qs:
        exp = pred.explanation if isinstance(pred.explanation, dict) else {}
        feats = pred.features if isinstance(pred.features, dict) else {}
        ens_pct = float(exp.get('ensemble_percentile') or pred.score or 0.0)
        per_model = exp.get('per_model_percentile') if isinstance(exp.get('per_model_percentile'), dict) else None
        top_feats = exp.get('top_features') if isinstance(exp.get('top_features'), dict) else None

        info = classify_anomaly(
            feats,
            ensemble_percentile=ens_pct,
            per_model_percentile=per_model,
            top_features=top_feats,
        )

        # Hide empty/zero-flow legacy artifacts by default so users see real network anomalies
        if info['is_zero_activity'] and not include_idle:
            continue

        dev_id = str(exp.get('device_id') or (pred.flow.device.device_id if pred.flow and pred.flow.device_id else 'unknown'))
        src_ip = pred.flow.src_ip if pred.flow else ''
        dst_ip = pred.flow.dst_ip if pred.flow else ''

        type_counts[info['anomaly_type']] = type_counts.get(info['anomaly_type'], 0) + 1
        if info['is_dos_pattern']:
            dos_count += 1
        if info['is_attack_pattern']:
            attack_count += 1
        if info['severity'] == 'high':
            high_count += 1
        affected_devices.add(dev_id)

        if type_filter and info['anomaly_type'] != type_filter:
            continue
        if severity_filter and info['severity'] != severity_filter:
            continue
        if device_query:
            hay = f"{dev_id} {src_ip} {dst_ip} {' '.join(info['tags'])} {info['anomaly_type']}".lower()
            if device_query.lower() not in hay:
                continue

        records.append({
            'prediction': pred,
            'prediction_id': pred.prediction_id,
            'timestamp': pred.created_at,
            'device_id': dev_id,
            'src_ip': src_ip,
            'dst_ip': dst_ip,
            'anomaly_type': info['anomaly_type'],
            'tags': info['tags'],
            'is_dos_pattern': info['is_dos_pattern'],
            'is_attack_pattern': info['is_attack_pattern'],
            'attack_boost': info['attack_boost'],
            'ensemble_percentile': ens_pct,
            'priority_score': info['priority_score'],
            'severity': info['severity'],
            'why': info['why'],
            'agreeing_models': info['agreeing_models'],
            'total_models': info['total_models'],
            'flows_per_sec': feats.get('flows_per_sec', 0.0),
            'bytes_per_sec': feats.get('bytes_per_sec', 0.0),
            'syn_count': int(float(feats.get('syn_count') or 0.0)),
            'unique_dst_ports': int(float(feats.get('unique_dst_ports') or 0.0)),
            'rst_pct': round(float(feats.get('failed_or_rst_ratio') or 0.0) * 100.0, 1),
            'status': pred.status,
        })

    if sort_by == 'newest':
        records.sort(key=lambda r: r['timestamp'], reverse=True)
    else:
        # Default: highest weighted priority (DoS/DDoS and attacks rise to the top), then newest
        records.sort(key=lambda r: (r['priority_score'], r['timestamp']), reverse=True)

    paginator = Paginator(records, 25)
    page_obj = paginator.get_page(request.GET.get('page'))

    type_breakdown = sorted(
        [{'name': k, 'count': v} for k, v in type_counts.items()],
        key=lambda x: x['count'],
        reverse=True,
    )

    return render(request, 'dashboard/anomalies.html', {
        'page_name': 'anomalies',
        'page_obj': page_obj,
        'anomaly_types': ANOMALY_TYPES,
        'type_breakdown': type_breakdown,
        'total_anomalies': sum(type_counts.values()),
        'filtered_count': len(records),
        'dos_count': dos_count,
        'attack_count': attack_count,
        'high_count': high_count,
        'device_count': len(affected_devices),
        'type_filter': type_filter,
        'severity_filter': severity_filter,
        'device_query': device_query,
        'sort_by': sort_by,
        'include_idle': include_idle,
        'show_dismissed': show_dismissed,
    })

