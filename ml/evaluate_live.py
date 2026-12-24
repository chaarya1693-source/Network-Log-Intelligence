"""
ml/evaluate_live.py -- Time-ordered, leakage-free evaluation of the 5 unsupervised
models and ensemble against lab/anomaly_log.csv.

Usage:
    python -m ml.evaluate_live --device all
    python -m ml.evaluate_live --device NET:aa:bb:cc:dd:ee:01

Labels from lab/anomaly_log.csv are used strictly for validation threshold search
and held-out test evaluation — NEVER for fitting unsupervised model weights.
"""
from __future__ import annotations

import argparse
import json
import os
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, List, Optional, Tuple

import yaml

from ml.behavior import (
    WINDOW_SCHEMA_VERSION,
    build_and_persist_device_windows,
    window_dict_to_vector,
)
from ml.eval import compute_classification_metrics, load_anomaly_log
from ml.models.ensemble import AnomalyEnsemble, score_to_percentile
from ml.train_live import MODEL_CLASSES

BASE_DIR = Path(__file__).resolve().parent.parent


def _load_ml_config() -> dict:
    cfg_path = BASE_DIR / 'config' / 'settings.yaml'
    try:
        with open(cfg_path, 'r', encoding='utf-8') as f:
            return (yaml.safe_load(f) or {}).get('ml', {})
    except Exception:
        return {}


def _label_windows(windows: list, intervals: List[dict]) -> List[int]:
    """Label each window 1 if it overlaps an anomaly_log interval for its device, else 0."""
    labels: List[int] = []
    for w in windows:
        dev_id = w.device.device_id if getattr(w, 'device', None) else ''
        is_atk = 0
        for iv in intervals:
            dev_match = (not iv['device']) or (iv['device'] == 'all') or (iv['device'] == dev_id)
            if dev_match and w.window_end >= iv['start'] and w.window_start <= iv['end']:
                is_atk = 1
                break
        labels.append(is_atk)
    return labels


def _best_f1_threshold(
    y_val: List[int],
    scores_val: List[float],
) -> Tuple[float, float]:
    """Search candidate thresholds strictly on validation data to maximize positive-class F1."""
    if not scores_val or not y_val:
        return 0.0, 0.0
    candidates = sorted(set(round(s, 6) for s in scores_val))
    best_th = candidates[-1]
    best_f1 = -1.0
    for th in candidates:
        preds = [1 if s >= th else 0 for s in scores_val]
        met = compute_classification_metrics(y_val, preds)
        f1 = met['f1_positive']
        if f1 > best_f1 or (f1 == best_f1 and th > best_th):
            best_f1 = f1
            best_th = th
    return float(best_th), round(max(0.0, best_f1), 4)


def evaluate_live(
    device_arg: str = 'all',
    anomaly_log_path: Optional[Path] = None,
    output_path: Optional[Path] = None,
    min_attack_windows: Optional[int] = None,
    f1_floor: Optional[float] = None,
    window_seconds: Optional[int] = None,
) -> dict:
    """
    Build DeviceWindows, label from anomaly_log.csv, split chronologically
    (train/val/test without shuffling), fit unsupervised models on normal train rows,
    tune thresholds strictly on validation, evaluate on held-out test, and save JSON.
    """
    os.environ.setdefault('DJANGO_SETTINGS_MODULE', 'forensics_core.settings')
    import django
    django.setup()
    from database_app.models import Device, DeviceWindow

    cfg = _load_ml_config()
    win_secs = int(window_seconds if window_seconds is not None else cfg.get('window_seconds', 10))
    min_atk = int(min_attack_windows if min_attack_windows is not None else cfg.get('min_attack_windows', 3))
    floor = float(f1_floor if f1_floor is not None else cfg.get('ensemble_f1_floor', 0.2))
    log_path = Path(anomaly_log_path or (BASE_DIR / cfg.get('anomaly_log_path', 'lab/anomaly_log.csv')))
    out_file = Path(output_path or (BASE_DIR / cfg.get('eval_report_path', 'ml/reports/latest_eval.json')))
    out_file.parent.mkdir(parents=True, exist_ok=True)

    build_and_persist_device_windows(window_seconds=win_secs)

    qs = DeviceWindow.objects.select_related('device').order_by('window_start', 'id')
    if device_arg and device_arg != 'all':
        dev = Device.objects.filter(device_id=device_arg).first()
        qs = qs.filter(device=dev) if dev else DeviceWindow.objects.none()
    windows = list(qs)

    intervals = load_anomaly_log(log_path)
    y_all = _label_windows(windows, intervals)
    n_attack = sum(y_all)
    n_normal = len(y_all) - n_attack
    now_iso = datetime.now(timezone.utc).isoformat()

    if not windows or not intervals or n_attack < min_atk:
        reason = (
            f"Refusing to report evaluation metrics: found {n_attack} labeled attack window(s) "
            f"across {len(windows)} total window(s), fewer than required minimum ({min_atk}). "
            f"Record labeled lab intervals with 'python -m lab.mark_attack start <type> <device>' / 'stop'."
        )
        payload = {
            'status': 'insufficient_labels',
            'generated_at': now_iso,
            'device': device_arg,
            'feature_schema_version': WINDOW_SCHEMA_VERSION,
            'min_attack_windows': min_atk,
            'f1_floor': floor,
            'total_windows': len(windows),
            'normal_windows': n_normal,
            'attack_windows': n_attack,
            'message': reason,
            'models': {},
        }
        out_file.write_text(json.dumps(payload, indent=2), encoding='utf-8')
        return payload

    X_all = [window_dict_to_vector(w.features or {}) for w in windows]
    n = len(X_all)
    # Time-ordered split: 50% train, 25% validation, 25% test (no shuffling)
    t_end = max(1, int(n * 0.50))
    v_end = max(t_end + 1, int(n * 0.75))
    v_end = min(v_end, n - 1) if n >= 3 else v_end

    X_tr_raw, y_tr = X_all[:t_end], y_all[:t_end]
    X_val, y_val = X_all[t_end:v_end], y_all[t_end:v_end]
    X_te, y_te = X_all[v_end:], y_all[v_end:]

    # Train unsupervised models ONLY on normal windows in the training slice
    X_tr_normal = [x for x, y in zip(X_tr_raw, y_tr) if y == 0]
    if not X_tr_normal:
        X_tr_normal = X_tr_raw

    # Ensure validation has scores even in small windows; never touch test for thresholds
    if not X_val:
        X_val, y_val = X_tr_raw, y_tr
    if not X_te:
        X_te, y_te = X_val, y_val

    fitted_models = []
    model_results: Dict[str, dict] = {}
    val_weights: Dict[str, float] = {}

    for cls in MODEL_CLASSES:
        m = cls(random_state=42)
        m.fit(X_tr_normal)
        val_scores = m.score(X_val)
        m.val_scores = sorted(val_scores)
        best_th, val_f1 = _best_f1_threshold(y_val, val_scores)
        m.threshold = best_th

        test_scores = m.score(X_te)
        test_preds = [1 if s >= best_th else 0 for s in test_scores]
        metrics = compute_classification_metrics(y_te, test_preds, scores=test_scores)
        included = val_f1 >= floor
        val_weights[m.model_name] = round(val_f1, 4) if included else 0.0

        model_results[m.model_name] = {
            'threshold': round(best_th, 6),
            'val_f1': val_f1,
            'included_in_ensemble': included,
            'test_metrics': metrics,
        }
        fitted_models.append(m)

    # Evaluate weighted ensemble with validation-selected threshold
    ens = AnomalyEnsemble(fitted_models, weights=val_weights, f1_floor=floor)
    ens_val_scores = [r['ensemble_percentile'] for r in ens.score_windows(X_val)]
    ens_th, ens_val_f1 = _best_f1_threshold(y_val, ens_val_scores)
    ens.threshold_percentile = ens_th

    ens_test_scores = [r['ensemble_percentile'] for r in ens.score_windows(X_te)]
    ens_test_preds = [1 if s >= ens_th else 0 for s in ens_test_scores]
    ens_metrics = compute_classification_metrics(y_te, ens_test_preds, scores=ens_test_scores)
    model_results['Ensemble'] = {
        'threshold': round(ens_th, 4),
        'val_f1': ens_val_f1,
        'included_in_ensemble': True,
        'weights_used': val_weights,
        'test_metrics': ens_metrics,
    }

    run_id = f"eval_live_{datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')}"
    run_dir = out_file.parent / run_id
    run_dir.mkdir(parents=True, exist_ok=True)

    payload = {
        'status': 'ok',
        'run_id': run_id,
        'generated_at': now_iso,
        'device': device_arg,
        'feature_schema_version': WINDOW_SCHEMA_VERSION,
        'min_attack_windows': min_atk,
        'f1_floor': floor,
        'total_windows': len(windows),
        'normal_windows': n_normal,
        'attack_windows': n_attack,
        'split_sizes': {
            'train': len(X_tr_raw),
            'train_normal': len(X_tr_normal),
            'val': len(X_val),
            'test': len(X_te),
        },
        'anomaly_log': str(log_path),
        'models': model_results,
    }
    json_str = json.dumps(payload, indent=2)
    out_file.write_text(json_str, encoding='utf-8')
    (run_dir / 'evaluation.json').write_text(json_str, encoding='utf-8')
    return payload


def main() -> None:
    parser = argparse.ArgumentParser(description='Evaluate unsupervised models on labeled live windows')
    parser.add_argument('--device', default='all', help='Device ID or "all"')
    parser.add_argument('--anomaly-log', default=None, help='Path to anomaly_log.csv')
    parser.add_argument('--min-attack-windows', type=int, default=None)
    parser.add_argument('--f1-floor', type=float, default=None)
    args = parser.parse_args()

    res = evaluate_live(
        device_arg=args.device,
        anomaly_log_path=Path(args.anomaly_log) if args.anomaly_log else None,
        min_attack_windows=args.min_attack_windows,
        f1_floor=args.f1_floor,
    )
    if res['status'] != 'ok':
        print(res['message'])
        return
    print(
        f"Evaluation complete ({res['run_id']}): "
        f"normal={res['normal_windows']} attack={res['attack_windows']}"
    )
    for name, info in res['models'].items():
        m = info['test_metrics']
        print(
            f"  {name:20s} th={info['threshold']:<8} val_f1={info['val_f1']:.4f} "
            f"test_p={m['precision']:.4f} test_r={m['recall']:.4f} "
            f"test_f1={m['f1_positive']:.4f} fpr={m['false_positive_rate']:.4f}"
        )


if __name__ == '__main__':
    main()
