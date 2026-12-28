"""
ml/models/ensemble.py -- Percentile-normalized unsupervised ensemble.

Converts each model's raw score into a 0-100 percentile against its validation
(or baseline) score distribution, combines them (mean by default), and returns
the top deviating features as a human-readable reason.
"""
from __future__ import annotations

import bisect
from typing import Dict, List, Optional

from ml.models.base import BaseAnomalyModel


def score_to_percentile(score: float, ref_sorted: List[float]) -> float:
    """Convert `score` to a [0, 100] percentile relative to `ref_sorted`."""
    if not ref_sorted:
        return 50.0
    pos = bisect.bisect_right(ref_sorted, score)
    return round((pos / len(ref_sorted)) * 100.0, 2)


def load_eval_weights(
    eval_json_path: str | Path,
    f1_floor: float = 0.0,
) -> Dict[str, float]:
    """
    Load validation-F1 weights from ml/reports/latest_eval.json.
    Models whose validation F1 is below `f1_floor` receive weight 0.0 (excluded).
    Returns empty dict when no valid labeled evaluation report exists.
    """
    import json
    from pathlib import Path as _Path

    path = _Path(eval_json_path)
    if not path.exists():
        return {}
    try:
        data = json.loads(path.read_text(encoding='utf-8'))
    except Exception:
        return {}
    if data.get('status') != 'ok':
        return {}
    models_data = data.get('models') or {}
    weights: Dict[str, float] = {}
    for name, info in models_data.items():
        if name == 'Ensemble' or not isinstance(info, dict):
            continue
        val_f1 = float(info.get('val_f1', 0.0))
        weights[name] = round(val_f1, 4) if val_f1 >= f1_floor else 0.0
    return weights


class AnomalyEnsemble:
    """Combines multiple fitted BaseAnomalyModel instances via score percentiles."""

    def __init__(
        self,
        models: List[BaseAnomalyModel],
        weights: Optional[Dict[str, float]] = None,
        threshold_percentile: float = 99.0,
        f1_floor: float = 0.0,
        min_agree_models: int = 3,
        agree_percentile: float = 92.0,
    ):
        self.models = models
        self.weights = weights or {}
        self.threshold_percentile = threshold_percentile
        self.f1_floor = float(f1_floor)
        self.min_agree_models = int(min_agree_models)
        self.agree_percentile = float(agree_percentile)

    def _active_models_and_weights(self) -> List[tuple]:
        if not self.weights:
            return [(m, 1.0) for m in self.models]
        selected = []
        for m in self.models:
            w = float(self.weights.get(m.model_name, 0.0))
            if w > 0.0 and w >= self.f1_floor:
                selected.append((m, w))
        # Fall back to all models with equal weight if none clear the floor
        if not selected:
            return [(m, 1.0) for m in self.models]
        return selected

    def score_windows(
        self,
        X: List[List[float]],
        feature_dicts: Optional[List[Dict[str, float]]] = None,
    ) -> List[dict]:
        """
        Score each row in X across active models.
        Uses a higher default threshold (99th pct), multi-model consensus,
        and high weightage for DoS/DDoS and explicit attack patterns to cut
        false positives on normal baseline traffic.
        """
        if not X or not self.models:
            return []

        from ml.anomaly_classifier import classify_anomaly
        from ml.behavior import WINDOW_FEATURE_NAMES

        active = self._active_models_and_weights()
        active_names = {m.model_name for m, _ in active}
        raw_by_model = {m.model_name: m.score(X) for m in self.models}
        results: List[dict] = []

        for i, row in enumerate(X):
            per_raw: Dict[str, float] = {}
            per_pct: Dict[str, float] = {}
            weighted_sum = 0.0
            total_w = 0.0

            for m in self.models:
                s = raw_by_model[m.model_name][i]
                pct = score_to_percentile(s, m.val_scores)
                per_raw[m.model_name] = s
                per_pct[m.model_name] = pct

            agreeing = 0
            for m, w in active:
                p = per_pct[m.model_name]
                weighted_sum += w * p
                total_w += w
                if p >= self.agree_percentile:
                    agreeing += 1

            ens_pct = round(weighted_sum / max(total_w, 1e-6), 2)
            top_feats = active[0][0].explain(row, top_k=3)

            feat_dict = (
                feature_dicts[i]
                if feature_dicts is not None and i < len(feature_dicts)
                else {name: float(row[idx]) for idx, name in enumerate(WINDOW_FEATURE_NAMES) if idx < len(row)}
            )
            cls_info = classify_anomaly(
                feat_dict,
                ensemble_percentile=ens_pct,
                per_model_percentile=per_pct,
                top_features=top_feats,
            )

            # Never flag empty/idle windows or harmless first-visit HTTPS/CDN bursts.
            if cls_info['is_zero_activity'] or cls_info.get('is_benign_web_burst'):
                is_anom = False
            elif cls_info['is_dos_pattern'] and ens_pct >= 70.0:
                # High weightage for DoS/DDoS / flood indicators
                is_anom = True
            elif cls_info['is_attack_pattern'] and cls_info['attack_signal'] >= 55.0 and ens_pct >= 80.0:
                is_anom = True
            else:
                req_agree = min(self.min_agree_models, len(active))
                is_anom = ens_pct >= self.threshold_percentile and agreeing >= req_agree

            results.append({
                'per_model_raw': per_raw,
                'per_model_percentile': per_pct,
                'active_models': sorted(active_names),
                'ensemble_percentile': ens_pct,
                'is_anomalous': is_anom,
                'top_features': top_feats,
                'reason': cls_info['why'],
                'anomaly_type': cls_info['anomaly_type'],
                'tags': cls_info['tags'],
                'is_attack_pattern': cls_info['is_attack_pattern'],
                'is_dos_pattern': cls_info['is_dos_pattern'],
                'attack_boost': cls_info['attack_boost'],
                'priority_score': cls_info['priority_score'],
                'severity': cls_info['severity'],
                'alert_type': cls_info['alert_type'],
                'agreeing_models': agreeing,
                'total_models': len(active),
            })

        return results
