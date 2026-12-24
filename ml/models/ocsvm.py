"""
ml/models/ocsvm.py -- One-Class SVM anomaly detector.
"""
from __future__ import annotations

import math
from typing import List, Optional

from ml.models.base import BaseAnomalyModel


class OCSVMDetector(BaseAnomalyModel):
    """OneClassSVM with RBF-kernel distance pure-Python fallback."""

    model_name = 'OneClassSVM'

    def __init__(
        self,
        nu: float = 0.05,
        gamma: str = 'scale',
        random_state: int = 42,
        log1p_indices: Optional[List[int]] = None,
        feature_names: Optional[List[str]] = None,
    ):
        super().__init__(
            log1p_indices=log1p_indices,
            feature_names=feature_names,
            random_state=random_state,
        )
        self.nu = nu
        self.gamma = gamma
        self._sk_model = None
        self._support_rows: List[List[float]] = []

    def _fit_transformed(self, X_scaled: List[List[float]]) -> None:
        try:
            from sklearn.svm import OneClassSVM  # type: ignore[import]
            model = OneClassSVM(nu=self.nu, gamma=self.gamma)
            model.fit(X_scaled)
            self._sk_model = model
            self.backend = 'sklearn_ocsvm'
        except ImportError:
            self._sk_model = None
            self._support_rows = [list(r) for r in X_scaled[:200]]
            self.backend = 'pure_python_rbf'

    def _score_transformed(self, X_scaled: List[List[float]]) -> List[float]:
        if self._sk_model is not None:
            return [float(-v) for v in self._sk_model.decision_function(X_scaled)]

        gamma_val = 1.0 / max(len(X_scaled[0]), 1)
        scores = []
        for row in X_scaled:
            sim = sum(
                math.exp(-gamma_val * sum((row[j] - sv[j]) ** 2 for j in range(len(row))))
                for sv in self._support_rows
            ) / max(len(self._support_rows), 1)
            scores.append(1.0 - sim)
        return scores
