"""
ml/train_live.py -- Train all 5 unsupervised models on live SQLite DeviceWindows.

Usage:
    python -m ml.train_live --device all
    python -m ml.train_live --device NET:aa:bb:cc:dd:ee:01

Uses a strictly TIME-ORDERED train/validation/test split (no shuffling, no
leakage between devices). Trains per-device models when a device has >= min_windows;
otherwise falls back to a global model trained across all baseline windows.
"""
from __future__ import annotations

import argparse
import os
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, List, Optional, Tuple

import yaml

from ml.behavior import (
    WINDOW_SCHEMA_VERSION,
    build_and_persist_device_windows,
    window_dict_to_vector,
)
from ml.models.autoencoder import AutoencoderDetector
from ml.models.base import BaseAnomalyModel
from ml.models.isolation_forest import IsolationForestDetector
from ml.models.lof import LOFDetector
from ml.models.ocsvm import OCSVMDetector
from ml.models.statistical_baseline import StatisticalBaselineDetector

MODEL_CLASSES = [
    IsolationForestDetector,
    AutoencoderDetector,
    LOFDetector,
    OCSVMDetector,
    StatisticalBaselineDetector,
]


def _load_ml_config() -> dict:
    cfg_path = Path(__file__).resolve().parent.parent / 'config' / 'settings.yaml'
    try:
        with open(cfg_path, 'r', encoding='utf-8') as f:
            return (yaml.safe_load(f) or {}).get('ml', {})
    except Exception:
        return {}


def _safe_dir_key(device_id: str) -> str:
    return re.sub(r'[^A-Za-z0-9._-]', '_', device_id)


def time_ordered_split_vectors(
    X: List[List[float]],
    train_ratio: float = 0.6,
    val_ratio: float = 0.2,
) -> Tuple[List[List[float]], List[List[float]], List[List[float]]]:
    """Contiguous chronological train/val/test split (no shuffling)."""
    n = len(X)
    if n < 3:
        return X, X, []
    t_end = max(1, int(n * train_ratio))
    v_end = max(t_end + 1, int(n * (train_ratio + val_ratio)))
    v_end = min(v_end, n)
    X_tr = X[:t_end]
    X_val = X[t_end:v_end] or X_tr
    X_te = X[v_end:]
    return X_tr, X_val, X_te


def train_models_on_vectors(
    X_ordered: List[List[float]],
    scope_key: str,
    models_dir: Path,
    persist_db: bool = True,
) -> List[BaseAnomalyModel]:
    """Fit all 5 models on X_train, tune thresholds on X_val, save & register ModelVersion."""
    X_tr, X_val, _X_te = time_ordered_split_vectors(X_ordered)
    version_tag = datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')
    trained: List[BaseAnomalyModel] = []

    for cls in MODEL_CLASSES:
        model = cls(random_state=42)
        model.fit(X_tr)
        th = model.set_threshold_from_validation(X_val, percentile=95.0)
        save_dir = models_dir / _safe_dir_key(scope_key) / model.model_name
        model.save(
            save_dir,
            feature_schema_version=WINDOW_SCHEMA_VERSION,
            model_version=f"{scope_key}:{version_tag}",
            extra={'train_windows': len(X_tr), 'val_windows': len(X_val)},
        )
        trained.append(model)

        if persist_db:
            import time
            from django.db.utils import OperationalError
            from database_app.models import ModelVersion

            last_exc = None
            for attempt in range(5):
                try:
                    ModelVersion.objects.update_or_create(
                        model_name=f"{model.model_name}@{scope_key}",
                        version=version_tag,
                        defaults={
                            'feature_schema_version': WINDOW_SCHEMA_VERSION,
                            'artifact_path': str(save_dir),
                            'metrics': {'threshold': th, 'train_windows': len(X_tr), 'val_windows': len(X_val)},
                            'is_active': True,
                        },
                    )
                    last_exc = None
                    break
                except OperationalError as exc:
                    if 'locked' not in str(exc).lower() and 'busy' not in str(exc).lower():
                        raise
                    last_exc = exc
                    time.sleep(0.5 * (attempt + 1))
            if last_exc is not None:
                raise last_exc

    return trained


def train_live(
    device_arg: str = 'all',
    models_dir: Optional[Path] = None,
    min_windows: Optional[int] = None,
    persist_db: bool = True,
) -> dict:
    """
    Build any pending DeviceWindows from DB, then train per-device models
    (falling back to '_global' when a device has < min_windows).
    """
    os.environ.setdefault('DJANGO_SETTINGS_MODULE', 'forensics_core.settings')
    import django
    django.setup()
    from database_app.models import Device, DeviceWindow

    ml_cfg = _load_ml_config()
    win_secs = int(ml_cfg.get('window_seconds', 10))
    min_win = int(min_windows if min_windows is not None else ml_cfg.get('min_windows', 20))
    out_root = models_dir or Path(ml_cfg.get('models_dir', 'ml/saved_models'))

    build_and_persist_device_windows(window_seconds=win_secs)

    if device_arg == 'all':
        devices = list(Device.objects.filter(device_type='network_host'))
    else:
        devices = list(Device.objects.filter(device_id=device_arg))

    summary: Dict[str, dict] = {}
    all_windows = [
        w for w in DeviceWindow.objects.filter(device__device_type='network_host').order_by('window_start')
        if w.source_flow_ids
    ]
    if not all_windows:
        all_windows = list(DeviceWindow.objects.filter(device__device_type='network_host').order_by('window_start'))
    if not all_windows:
        return {'status': 'no_windows', 'trained_scopes': []}

    # Always train/update _global baseline across all windows (chronological)
    global_vecs = [window_dict_to_vector(w.features) for w in all_windows]
    train_models_on_vectors(global_vecs, '_global', out_root, persist_db=persist_db)
    summary['_global'] = {'windows': len(global_vecs), 'mode': 'global'}

    for dev in devices:
        dev_wins = list(DeviceWindow.objects.filter(device=dev).order_by('window_start'))
        if len(dev_wins) >= min_win:
            vecs = [window_dict_to_vector(w.features) for w in dev_wins]
            train_models_on_vectors(vecs, dev.device_id, out_root, persist_db=persist_db)
            summary[dev.device_id] = {'windows': len(vecs), 'mode': 'per_device'}
        else:
            summary[dev.device_id] = {
                'windows': len(dev_wins),
                'mode': 'fallback_global',
                'reason': f'<{min_win} windows',
            }

    return {'status': 'ok', 'trained_scopes': list(summary.keys()), 'details': summary}


def load_models_for_device(
    device_id: str,
    models_dir: Optional[Path] = None,
) -> List[BaseAnomalyModel]:
    """Load per-device models if saved and matching WINDOW_SCHEMA_VERSION, else fall back to '_global'."""
    import json
    import logging

    log = logging.getLogger('ml.train_live')
    ml_cfg = _load_ml_config()
    root = models_dir or Path(ml_cfg.get('models_dir', 'ml/saved_models'))
    for scope in (_safe_dir_key(device_id), '_global'):
        scope_dir = root / scope
        if not scope_dir.exists():
            continue
        loaded: List[BaseAnomalyModel] = []
        for cls in MODEL_CLASSES:
            m_dir = scope_dir / cls.model_name
            meta_path = m_dir / 'metadata.json'
            pkl_path = m_dir / 'model.pkl'
            if not pkl_path.exists():
                continue
            if meta_path.exists():
                try:
                    meta = json.loads(meta_path.read_text(encoding='utf-8'))
                    saved_ver = str(meta.get('feature_schema_version') or '')
                    if saved_ver != WINDOW_SCHEMA_VERSION:
                        log.warning(
                            "Ignoring %s (%s): schema %s != current %s. Retrain with ml.train_live.",
                            cls.model_name, scope, saved_ver or 'unknown', WINDOW_SCHEMA_VERSION,
                        )
                        continue
                except Exception:
                    continue
            model = cls.load(m_dir)
            if getattr(model, 'feature_schema_version', '') != WINDOW_SCHEMA_VERSION:
                log.warning(
                    "Ignoring loaded %s (%s): schema %s != current %s.",
                    cls.model_name, scope, getattr(model, 'feature_schema_version', 'unknown'), WINDOW_SCHEMA_VERSION,
                )
                continue
            loaded.append(model)
        if loaded:
            return loaded
    return []


def main() -> None:
    parser = argparse.ArgumentParser(description='Train unsupervised live-window models')
    parser.add_argument('--device', default='all', help='Device ID or "all"')
    parser.add_argument('--min-windows', type=int, default=None)
    args = parser.parse_args()
    res = train_live(device_arg=args.device, min_windows=args.min_windows)
    print(f"train_live status={res['status']} scopes={res['trained_scopes']}")


if __name__ == '__main__':
    main()
