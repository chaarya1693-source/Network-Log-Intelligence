"""
database_app/management/commands/score_live.py -- Live unsupervised scoring worker.

Continuously materializes completed 10-second DeviceWindows, scores them with
saved per-device (or global fallback) unsupervised models, updates device
rolling health scores, correlates recent unseen USB events,
preserves relevant ring-buffer PCAPs into the evidence vault, and writes
AIPrediction, RiskAssessment, and SecurityAlert (status UNDER_REVIEW).
"""
from __future__ import annotations

import logging
import time
from datetime import timedelta
from pathlib import Path
from typing import Any, Dict, List, Optional

import yaml
from django.core.management.base import BaseCommand

from collectors.network_collector import preserve_ring_pcap
from database_app.models import (
    AIPrediction,
    DeviceWindow,
    Event,
    NetworkFlow,
    RiskAssessment,
    SecurityAlert,
)
from ml.behavior import (
    WINDOW_SCHEMA_VERSION,
    build_and_persist_device_windows,
    window_dict_to_vector,
)
from ml.models.ensemble import AnomalyEnsemble, load_eval_weights
from ml.train_live import load_models_for_device

logger = logging.getLogger('forensics.score_live')

BASE_DIR = Path(__file__).resolve().parent.parent.parent.parent
SETTINGS_PATH = BASE_DIR / 'config' / 'settings.yaml'


def _load_ml_config() -> dict:
    if SETTINGS_PATH.exists():
        with open(SETTINGS_PATH, 'r', encoding='utf-8') as f:
            return (yaml.safe_load(f) or {}).get('ml', {})
    return {}


def _find_correlated_events(
    win: DeviceWindow,
    correlation_minutes: int,
) -> Dict[str, Any]:
    """Check for unseen USB events within N minutes before anomaly."""
    corr_delta = timedelta(minutes=correlation_minutes)
    corr_start = win.window_end - corr_delta
    corr_end = win.window_end

    reasons: List[str] = []
    event_ids: List[int] = list(win.source_event_ids or [])
    evidence_ids: List[int] = []
    boost = 0.0

    # Unseen/new USB device connected within correlation window
    usb_events = Event.objects.filter(
        event_type='usb_connected',
        event_timestamp__gte=corr_start,
        event_timestamp__lte=corr_end,
    ).select_related('device', 'evidence')
    for ev in usb_events:
        is_unseen = False
        if ev.device is not None:
            prior_count = Event.objects.filter(
                device=ev.device,
                event_type='usb_connected',
                event_timestamp__lt=corr_start,
            ).count()
            if prior_count == 0 or (ev.device.first_seen and ev.device.first_seen >= corr_start):
                is_unseen = True
        else:
            is_unseen = True

        if is_unseen:
            reasons.append(
                f"Unseen USB device connected ({ev.device.device_id if ev.device else 'unknown'}) "
                f"within {correlation_minutes} min before anomaly"
            )
            boost += 15.0
            event_ids.append(ev.event_id)
            if ev.evidence_id and ev.evidence:
                evidence_ids.append(ev.evidence.evidence_id)

    # Collect evidence IDs from window's own events
    if win.source_event_ids:
        str_ids = [x for x in win.source_event_ids if isinstance(x, str)]
        int_ids = [x for x in win.source_event_ids if isinstance(x, int)]
        q_events = (
            Event.objects.filter(event_id__in=str_ids).select_related('evidence')
            if str_ids
            else Event.objects.filter(id__in=int_ids).select_related('evidence')
        )
        for ev in q_events:
            if ev.evidence_id and ev.evidence:
                evidence_ids.append(ev.evidence.evidence_id)

    return {
        'reasons': reasons,
        'event_ids': sorted(set(event_ids)),
        'evidence_ids': sorted(set(evidence_ids)),
        'boost': boost,
    }


def _update_device_health(device) -> float:
    """Update rolling Device.health_score from recent AIPrediction percentiles."""
    recent_preds = list(
        AIPrediction.objects.filter(
            explanation__device_id=device.device_id,
            model_name='AnomalyEnsemble',
        )
        .order_by('-created_at')[:10]
    )
    if not recent_preds:
        return device.health_score

    excess = [max(0.0, (float(p.score) - 50.0) * 2.0) for p in recent_preds]
    health = round(max(0.0, min(100.0, 100.0 - (sum(excess) / len(excess)))), 1)
    device.health_score = health
    device.save(update_fields=['health_score'])
    return health


def score_once(
    models_dir: Optional[Path] = None,
    correlation_window_minutes: Optional[int] = None,
    window_seconds: Optional[int] = None,
) -> Dict[str, Any]:
    """Run one scoring pass over completed unscored DeviceWindows."""
    cfg = _load_ml_config()
    win_secs = int(window_seconds or cfg.get('window_seconds', 10))
    corr_mins = int(correlation_window_minutes or cfg.get('correlation_window_minutes', 5))
    ensemble_method = str(cfg.get('ensemble_method', 'mean'))
    f1_floor = float(cfg.get('ensemble_f1_floor', 0.2))
    eval_report_path = BASE_DIR / cfg.get('eval_report_path', 'ml/reports/latest_eval.json')
    eval_weights = load_eval_weights(eval_report_path, f1_floor=f1_floor)
    resolved_models_dir = Path(models_dir or (BASE_DIR / cfg.get('models_dir', 'ml/saved_models')))

    # Materialize any newly completed 10-second windows
    created_windows = build_and_persist_device_windows(window_seconds=win_secs)

    unscored = list(
        DeviceWindow.objects.filter(is_scored=False)
        .select_related('device')
        .order_by('window_start', 'id')
    )
    if not unscored:
        return {
            'windows_created': len(created_windows),
            'windows_scored': 0,
            'alerts_created': 0,
            'missing_models_devices': [],
        }

    # Cache loaded ensembles per device_id for this pass
    ensembles: Dict[str, Optional[AnomalyEnsemble]] = {}
    missing_devices: List[str] = []
    windows_scored = 0
    alerts_created = 0

    for win in unscored:
        dev = win.device
        dev_id = dev.device_id
        if dev_id not in ensembles:
            loaded = load_models_for_device(dev_id, models_dir=resolved_models_dir)
            if not loaded:
                logger.info(
                    "No trained models found for %s (or global); continuing collection.",
                    dev_id,
                )
                ensembles[dev_id] = None
                missing_devices.append(dev_id)
            else:
                ensembles[dev_id] = AnomalyEnsemble(
                    loaded,
                    weights=eval_weights,
                    f1_floor=f1_floor,
                )

        ensemble = ensembles[dev_id]
        if ensemble is None:
            continue

        vec = window_dict_to_vector(win.features or {})
        res = ensemble.score_windows([vec])[0]

        flow_ids = list(win.source_flow_ids or [])
        event_ids = list(win.source_event_ids or [])
        first_flow = None
        if flow_ids:
            from django.db.models import Q
            int_fids = [x for x in flow_ids if isinstance(x, int)]
            str_fids = [str(x) for x in flow_ids if isinstance(x, str)]
            q = Q()
            if int_fids:
                q |= Q(id__in=int_fids)
            if str_fids:
                q |= Q(flow_id__in=str_fids)
            if q:
                first_flow = NetworkFlow.objects.filter(q).order_by('id').first()
        first_event = None
        if event_ids:
            str_eids = [str(x) for x in event_ids if isinstance(x, str)]
            int_eids = [x for x in event_ids if isinstance(x, int)]
            if str_eids:
                first_event = Event.objects.filter(event_id__in=str_eids).order_by('id').first()
            elif int_eids:
                first_event = Event.objects.filter(id__in=int_eids).order_by('id').first()

        AIPrediction.objects.create(
            model_name='AnomalyEnsemble',
            feature_schema_version=WINDOW_SCHEMA_VERSION,
            event=first_event,
            flow=first_flow,
            features=win.features or {},
            score=round(float(res['ensemble_percentile']), 4),
            label='SUSPICIOUS' if res['is_anomalous'] else 'NORMAL',
            explanation={
                'per_model_raw': res['per_model_raw'],
                'per_model_percentile': res['per_model_percentile'],
                'top_features': res['top_features'],
                'reason': res['reason'],
                'source_flow_ids': flow_ids,
                'source_event_ids': event_ids,
                'device_id': dev_id,
                'window_id': win.id,
            },
            status='pending',
        )

        win.is_scored = True
        win.save(update_fields=['is_scored'])
        windows_scored += 1

        _update_device_health(dev)

        if res['is_anomalous']:
            corr = _find_correlated_events(win, corr_mins)
            risk_score = min(100.0, round(float(res['ensemble_percentile']) + corr['boost'], 2))
            risk_level = 'high' if risk_score >= 80.0 else ('medium' if risk_score >= 50.0 else 'low')
            severity = 'high' if (risk_score >= 90.0 or corr['reasons']) else 'medium'

            reason_parts = [res['reason']] + corr['reasons']
            full_reason = ' | '.join(reason_parts) + ' (indicator requiring human examination)'

            risk = RiskAssessment.objects.create(
                asset=dev_id,
                detector='AnomalyEnsemble+Correlation',
                score=risk_score,
                level=risk_level,
                factors=(
                    [
                        (
                            {'feature': f['feature'], 'z_abs': f.get('z_abs'), 'value': f.get('value')}
                            if isinstance(f, dict)
                            else {'feature': str(f), 'value': (win.features or {}).get(str(f))}
                        )
                        for f in res['top_features']
                    ]
                    + [{'correlation_rule': r} for r in corr['reasons']]
                ),
                linked_evidence_ids=corr['evidence_ids'],
                linked_event_ids=corr['event_ids'],
            )

            alert = SecurityAlert.objects.create(
                alert_type='LIVE_ANOMALY_INDICATOR',
                detector='AnomalyEnsemble',
                severity=severity,
                reason=full_reason,
                affected_asset=dev_id,
                metrics={
                    'ensemble_percentile': res['ensemble_percentile'],
                    'per_model_percentile': res['per_model_percentile'],
                    'features': win.features,
                    'source_flow_ids': flow_ids,
                    'window_id': win.id,
                    'correlated_rules': corr['reasons'],
                    'risk_score': risk_score,
                },
                linked_event_ids=corr['event_ids'],
                linked_evidence_ids=corr['evidence_ids'],
                status='UNDER_REVIEW',
            )

            # Preserve any ring-buffer PCAPs referenced by the window's flows
            preserved_ev_ids = list(corr['evidence_ids'])
            if flow_ids:
                from django.db.models import Q
                int_fids = [x for x in flow_ids if isinstance(x, int)]
                str_fids = [str(x) for x in flow_ids if isinstance(x, str)]
                q = Q()
                if int_fids:
                    q |= Q(id__in=int_fids)
                if str_fids:
                    q |= Q(flow_id__in=str_fids)
                pcaps_seen = set()
                for nf in (NetworkFlow.objects.filter(q) if q else NetworkFlow.objects.none()):
                    src_pcap = nf.source_pcap
                    if src_pcap and src_pcap not in pcaps_seen and Path(src_pcap).exists():
                        pcaps_seen.add(src_pcap)
                        ev_file = preserve_ring_pcap(
                            src_pcap,
                            alert=alert,
                            actor='score_live',
                            reason=f"Alert {alert.alert_id}: {res['reason']}",
                        )
                        if ev_file is not None and ev_file.evidence_id not in preserved_ev_ids:
                            preserved_ev_ids.append(ev_file.evidence_id)

            if preserved_ev_ids != corr['evidence_ids']:
                alert.linked_evidence_ids = sorted(set(preserved_ev_ids))
                alert.save(update_fields=['linked_evidence_ids'])
                risk.linked_evidence_ids = sorted(set(preserved_ev_ids))
                risk.save(update_fields=['linked_evidence_ids'])

            alerts_created += 1

    return {
        'windows_created': len(created_windows),
        'windows_scored': windows_scored,
        'alerts_created': alerts_created,
        'missing_models_devices': sorted(set(missing_devices)),
    }


class Command(BaseCommand):
    help = 'Continuously score completed 10-second DeviceWindows with saved unsupervised models.'

    def add_arguments(self, parser):
        parser.add_argument(
            '--interval',
            type=float,
            default=5.0,
            help='Polling interval in seconds between scoring passes (default: 5).',
        )
        parser.add_argument(
            '--once',
            action='store_true',
            help='Run a single scoring pass and exit.',
        )

    def handle(self, *args, **options):
        interval = max(1.0, float(options['interval']))
        once = bool(options['once'])
        self.stdout.write(
            self.style.SUCCESS(
                f"Starting live scoring worker (interval={interval}s, once={once})"
            )
        )
        try:
            while True:
                summary = score_once()
                self.stdout.write(
                    f"score_live pass: created={summary['windows_created']} "
                    f"scored={summary['windows_scored']} alerts={summary['alerts_created']}"
                )
                if once:
                    break
                time.sleep(interval)
        except KeyboardInterrupt:
            self.stdout.write("Live scoring worker stopped.")
