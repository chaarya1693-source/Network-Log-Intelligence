"""
ml/models/isolation_forest.py -- Unsupervised Isolation Forest anomaly detector.
"""
from __future__ import annotations

import math
from typing import List, Optional

from ml.models.base import BaseAnomalyModel


class IsolationForestDetector(BaseAnomalyModel):
    """Isolation Forest with sklearn backend and deterministic RMS z-score fallback."""

    model_name = 'IsolationForest'

    def __init__(
        self,
        contamination: float = 0.05,
        n_estimators: int = 100,
        random_state: int = 42,
        log1p_indices: Optional[List[int]] = None,
        feature_names: Optional[List[str]] = None,
    ):
        super().__init__(
            log1p_indices=log1p_indices,
            feature_names=feature_names,
            random_state=random_state,
        )
        self.contamination = contamination
        self.n_estimators = n_estimators
        self._sk_model = None
        self.threshold = 2.5

    def _fit_transformed(self, X_scaled: List[List[float]]) -> None:
        try:
            from sklearn.ensemble import IsolationForest  # type: ignore[import]
            model = IsolationForest(
                n_estimators=self.n_estimators,
                contamination=self.contamination,
                random_state=self.random_state,
            )
            model.fit(X_scaled)
            self._sk_model = model
            self.backend = 'sklearn_isolation_forest'
        except ImportError:
            self._sk_model = None
            self.backend = 'pure_python_zscore'

    def _score_transformed(self, X_scaled: List[List[float]]) -> List[float]:
        if self._sk_model is not None:
            raw = self._sk_model.decision_function(X_scaled)
            return [float(-v + 0.5) for v in raw]
        return [
            math.sqrt(sum(v * v for v in row) / max(len(row), 1))
            for row in X_scaled
        ]

    # Backward-compatible 4-arg fit helper for existing tests
    def fit(self, X_train: List[List[float]], y_train=None, X_val=None, y_val=None):  # type: ignore[override]
        if y_train is not None:
            X_benign = [x for x, y in zip(X_train, y_train) if y == 0]
            if not X_benign:
                raise ValueError("IsolationForestDetector requires at least one BENIGN training sample")
            super().fit(X_benign)
            if X_val:
                self.set_threshold_from_validation(X_val, percentile=95.0)
            return {'backend': self.backend, 'threshold': self.threshold, 'benign_train_count': len(X_benign)}
        return super().fit(X_train)
