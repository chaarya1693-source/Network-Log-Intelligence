"""
ml/models/base.py -- Unified interface for all unsupervised anomaly models.

Every model implements:
  - fit(X)
  - score(X) -> List[float]   (higher = more anomalous)
  - save(dir_path, *, feature_schema_version, model_version, extra=None)
  - load(dir_path)
"""
from __future__ import annotations

import json
import pickle
from abc import ABC, abstractmethod
from pathlib import Path
from typing import Dict, List, Optional, Tuple

from ml.behavior import WINDOW_FEATURE_NAMES, WINDOW_LOG1P_INDICES, WINDOW_SCHEMA_VERSION
from ml.preprocessing import FlowPreprocessor


class BaseAnomalyModel(ABC):
    """Abstract base class for unsupervised anomaly detectors."""

    model_name: str = 'BaseAnomalyModel'

    def __init__(
        self,
        log1p_indices: Optional[List[int]] = None,
        feature_names: Optional[List[str]] = None,
        random_state: int = 42,
    ):
        self.random_state = random_state
        self.feature_names: List[str] = list(feature_names or WINDOW_FEATURE_NAMES)
        self.preprocessor = FlowPreprocessor(
            log1p_indices=WINDOW_LOG1P_INDICES if log1p_indices is None else log1p_indices
        )
        self.threshold: float = 0.0
        self.val_scores: List[float] = []
        self.feature_schema_version: str = WINDOW_SCHEMA_VERSION
        self.model_version: str = 'unversioned'
        self.backend: str = 'unknown'

    @abstractmethod
    def _fit_transformed(self, X_scaled: List[List[float]]) -> None:
        """Fit the underlying detector on preprocessed (log1p + scaled) training rows."""
        ...

    @abstractmethod
    def _score_transformed(self, X_scaled: List[List[float]]) -> List[float]:
        """Return raw anomaly scores (higher = more anomalous) on preprocessed rows."""
        ...

    def fit(self, X: List[List[float]]) -> 'BaseAnomalyModel':
        """Fit preprocessor on X (train only) and fit the detector."""
        if not X:
            raise ValueError(f"{self.model_name}: cannot fit on empty data")
        X_scaled = self.preprocessor.fit_transform(X)
        self._fit_transformed(X_scaled)
        return self

    def score(self, X: List[List[float]]) -> List[float]:
        """Transform X with train-fitted preprocessor and return anomaly scores."""
        if not X:
            return []
        X_scaled = self.preprocessor.transform(X)
        return [round(float(s), 6) for s in self._score_transformed(X_scaled)]

    def predict(self, X: List[List[float]]) -> Tuple[List[int], List[float]]:
        """Return (binary_labels, scores) using `self.threshold`."""
        scores = self.score(X)
        preds = [1 if s >= self.threshold else 0 for s in scores]
        return preds, scores

    def set_threshold_from_validation(
        self,
        X_val: List[List[float]],
        percentile: float = 95.0,
    ) -> float:
        """Score validation data and set threshold at `percentile`."""
        scores = self.score(X_val)
        self.val_scores = sorted(scores)
        if not self.val_scores:
            self.threshold = 0.0
            return self.threshold
        idx = min(len(self.val_scores) - 1, max(0, int((percentile / 100.0) * (len(self.val_scores) - 1))))
        self.threshold = float(self.val_scores[idx])
        return self.threshold

    def explain(self, x: List[float], top_k: int = 3) -> Dict[str, float]:
        """Top-k features with largest standardized deviation from training baseline."""
        x_scaled = self.preprocessor.transform([x])[0]
        devs = {
            self.feature_names[j] if j < len(self.feature_names) else f'f{j}': round(abs(x_scaled[j]), 4)
            for j in range(len(x_scaled))
        }
        return dict(sorted(devs.items(), key=lambda kv: kv[1], reverse=True)[:top_k])

    def save(
        self,
        dir_path: str | Path,
        *,
        feature_schema_version: str = WINDOW_SCHEMA_VERSION,
        model_version: str = 'v1',
        extra: Optional[dict] = None,
    ) -> Path:
        """Persist model weights, preprocessor, threshold, and metadata to `dir_path`."""
        out = Path(dir_path)
        out.mkdir(parents=True, exist_ok=True)
        self.feature_schema_version = feature_schema_version
        self.model_version = model_version

        with open(out / 'model.pkl', 'wb') as f:
            pickle.dump(self, f)

        meta = {
            'model_name': self.model_name,
            'model_version': model_version,
            'feature_schema_version': feature_schema_version,
            'feature_names': self.feature_names,
            'backend': self.backend,
            'threshold': self.threshold,
            'val_scores_count': len(self.val_scores),
            'preprocessor': self.preprocessor.to_dict(),
            'extra': extra or {},
        }
        (out / 'metadata.json').write_text(json.dumps(meta, indent=2), encoding='utf-8')
        return out

    @classmethod
    def load(cls, dir_path: str | Path) -> 'BaseAnomalyModel':
        """Load a saved model from `dir_path`."""
        p = Path(dir_path) / 'model.pkl'
        with open(p, 'rb') as f:
            return pickle.load(f)
