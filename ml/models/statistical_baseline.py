"""
ml/models/statistical_baseline.py -- Median/MAD robust z-score & EWMA baseline detector.
"""
from __future__ import annotations

import statistics
from typing import List, Optional

from ml.models.base import BaseAnomalyModel


class StatisticalBaselineDetector(BaseAnomalyModel):
    """Median / MAD robust z-score detector with optional EWMA smoothing."""

    model_name = 'StatisticalBaseline'

    def __init__(
        self,
        ewma_alpha: float = 0.3,
        random_state: int = 42,
        log1p_indices: Optional[List[int]] = None,
        feature_names: Optional[List[str]] = None,
    ):
        super().__init__(
            log1p_indices=log1p_indices,
            feature_names=feature_names,
            random_state=random_state,
        )
        self.ewma_alpha = ewma_alpha
        self.medians: List[float] = []
        self.mads: List[float] = []

    def _fit_transformed(self, X_scaled: List[List[float]]) -> None:
        self.backend = 'median_mad_ewma'
        n_feats = len(X_scaled[0])
        self.medians = []
        self.mads = []
        for j in range(n_feats):
            col = [r[j] for r in X_scaled]
            med = statistics.median(col)
            mad = statistics.median([abs(v - med) for v in col])
            self.medians.append(med)
            self.mads.append(max(mad * 1.4826, 1e-3))

    def _score_transformed(self, X_scaled: List[List[float]]) -> List[float]:
        scores: List[float] = []
        ewma = 0.0
        for idx, row in enumerate(X_scaled):
            max_z = max(
                abs(row[j] - self.medians[j]) / self.mads[j]
                for j in range(len(self.medians))
            )
            ewma = max_z if idx == 0 else (self.ewma_alpha * max_z + (1.0 - self.ewma_alpha) * ewma)
            scores.append(0.7 * max_z + 0.3 * ewma)
        return scores
