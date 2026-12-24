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
        threshold_percentile: float = 95.0,
        f1_floor: float = 0.0,
    ):
        self.models = models
        self.weights = weights or {}
        self.threshold_percentile = threshold_percentile
        self.f1_floor = float(f1_floor)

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

    def score_windows(self, X: List[List[float]]) -> List[dict]:
        """
        Score each row in X across active models.
        Returns list of dicts with:
          - per_model_raw: {model_name: raw_score}
          - per_model_percentile: {model_name: 0..100}
          - ensemble_percentile: combined percentile (0..100)
          - is_anomalous: bool (>= threshold_percentile)
          - top_features: {feature_name: |z_score|}
          - reason: human-readable indicator string
        """
        if not X or not self.models:
            return []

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

            for m, w in active:
                weighted_sum += w * per_pct[m.model_name]
                total_w += w

            ens_pct = round(weighted_sum / max(total_w, 1e-6), 2)
            top_feats = active[0][0].explain(row, top_k=3)
            feat_str = ', '.join(f"{k} (z={v:.2f})" for k, v in top_feats.items())
            is_anom = ens_pct >= self.threshold_percentile
            reason = (
                f"Ensemble anomaly percentile {ens_pct:.1f}% "
                f"(threshold {self.threshold_percentile:.1f}%, models={len(active_names)}); "
                f"top deviating features: {feat_str}. Indicator requiring human review."
            )
            results.append({
                'per_model_raw': per_raw,
                'per_model_percentile': per_pct,
                'active_models': sorted(active_names),
                'ensemble_percentile': ens_pct,
                'is_anomalous': is_anom,
                'top_features': top_feats,
                'reason': reason,
            })

        return results
