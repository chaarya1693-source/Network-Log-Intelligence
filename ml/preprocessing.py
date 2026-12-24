"""
ml/preprocessing.py -- Feature preprocessing (log1p + StandardScaler).

Fits StandardScaler ONLY on training data and persists scaler parameters
alongside the model so inference and evaluation never leak test statistics.
"""
from __future__ import annotations

import math
import statistics
from typing import List, Optional


class FlowPreprocessor:
    """Apply log1p on bytes/rate indices followed by StandardScaler."""

    def __init__(self, log1p_indices: Optional[List[int]] = None):
        self.log1p_indices: List[int] = list(log1p_indices or [])
        self.means: List[float] = []
        self.stds: List[float] = []
        self._sk_scaler = None

    def _apply_log1p(self, X: List[List[float]]) -> List[List[float]]:
        if not self.log1p_indices:
            return [list(row) for row in X]
        idx_set = set(self.log1p_indices)
        out: List[List[float]] = []
        for row in X:
            out.append([
                math.log1p(max(0.0, float(v))) if j in idx_set else float(v)
                for j, v in enumerate(row)
            ])
        return out

    def fit(self, X_train: List[List[float]]) -> 'FlowPreprocessor':
        """Fit scaler strictly on X_train."""
        if not X_train:
            raise ValueError("Cannot fit FlowPreprocessor on empty training data")
        X_log = self._apply_log1p(X_train)
        n_feats = len(X_log[0])

        try:
            from sklearn.preprocessing import StandardScaler  # type: ignore[import]
            scaler = StandardScaler()
            scaler.fit(X_log)
            self._sk_scaler = scaler
            self.means = [float(m) for m in scaler.mean_]
            self.stds = [1.0 if float(s) < 1e-9 else float(s) for s in scaler.scale_]
        except ImportError:
            self._sk_scaler = None
            self.means = []
            self.stds = []
            for j in range(n_feats):
                col = [r[j] for r in X_log]
                self.means.append(statistics.mean(col))
                s = statistics.pstdev(col) if len(col) > 1 else 1.0
                self.stds.append(1.0 if s < 1e-9 else s)
        return self

    def transform(self, X: List[List[float]]) -> List[List[float]]:
        """Transform X using fitted log1p + standardization."""
        if not self.means:
            raise RuntimeError("FlowPreprocessor must be fitted before transform()")
        X_log = self._apply_log1p(X)
        return [
            [(row[j] - self.means[j]) / self.stds[j] for j in range(len(self.means))]
            for row in X_log
        ]

    def fit_transform(self, X_train: List[List[float]]) -> List[List[float]]:
        return self.fit(X_train).transform(X_train)

    def to_dict(self) -> dict:
        return {
            'log1p_indices': self.log1p_indices,
            'means': self.means,
            'stds': self.stds,
        }

    @classmethod
    def from_dict(cls, data: dict) -> 'FlowPreprocessor':
        obj = cls(log1p_indices=data.get('log1p_indices', []))
        obj.means = [float(v) for v in data.get('means', [])]
        obj.stds = [max(float(v), 1e-6) for v in data.get('stds', [])]
        return obj
