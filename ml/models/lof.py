"""
ml/models/lof.py -- Local Outlier Factor (novelty=True) anomaly detector.
"""
from __future__ import annotations

import math
from typing import List, Optional

from ml.models.base import BaseAnomalyModel


class LOFDetector(BaseAnomalyModel):
    """LocalOutlierFactor(novelty=True) with k-NN distance pure-Python fallback."""

    model_name = 'LOF'

    def __init__(
        self,
        n_neighbors: int = 10,
        random_state: int = 42,
        log1p_indices: Optional[List[int]] = None,
        feature_names: Optional[List[str]] = None,
    ):
        super().__init__(
            log1p_indices=log1p_indices,
            feature_names=feature_names,
            random_state=random_state,
        )
        self.n_neighbors = n_neighbors
        self._sk_model = None
        self._train_rows: List[List[float]] = []

    def _fit_transformed(self, X_scaled: List[List[float]]) -> None:
        k = max(1, min(self.n_neighbors, len(X_scaled) - 1)) if len(X_scaled) > 1 else 1
        try:
            from sklearn.neighbors import LocalOutlierFactor  # type: ignore[import]
            model = LocalOutlierFactor(n_neighbors=k, novelty=True)
            model.fit(X_scaled)
            self._sk_model = model
            self.backend = 'sklearn_lof'
        except ImportError:
            self._sk_model = None
            self._train_rows = [list(r) for r in X_scaled[:500]]
            self.backend = 'pure_python_knn'

    def _score_transformed(self, X_scaled: List[List[float]]) -> List[float]:
        if self._sk_model is not None:
            # decision_function: negative for outliers -> negate
            return [float(-v) for v in self._sk_model.decision_function(X_scaled)]

        k = max(1, min(self.n_neighbors, len(self._train_rows)))
        scores = []
        for row in X_scaled:
            dists = sorted(
                math.sqrt(sum((row[j] - tr[j]) ** 2 for j in range(len(row))))
                for tr in self._train_rows
            )
            scores.append(sum(dists[:k]) / k)
        return scores
