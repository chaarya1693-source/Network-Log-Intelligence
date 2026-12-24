"""
ml/models/autoencoder.py -- PyTorch dense autoencoder trained on normal data only.

Score = per-sample MSE reconstruction error (higher = more anomalous).
Runs on CPU by default with optional CUDA GPU; deterministic seed.
Includes a pure-Python linear reconstruction fallback when torch is absent.
"""
from __future__ import annotations

import statistics
from typing import List, Optional

from ml.models.base import BaseAnomalyModel


class AutoencoderDetector(BaseAnomalyModel):
    """Dense autoencoder anomaly detector."""

    model_name = 'Autoencoder'

    def __init__(
        self,
        hidden_dim: int = 8,
        bottleneck_dim: int = 4,
        epochs: int = 25,
        lr: float = 1e-2,
        random_state: int = 42,
        log1p_indices: Optional[List[int]] = None,
        feature_names: Optional[List[str]] = None,
    ):
        super().__init__(
            log1p_indices=log1p_indices,
            feature_names=feature_names,
            random_state=random_state,
        )
        self.hidden_dim = hidden_dim
        self.bottleneck_dim = bottleneck_dim
        self.epochs = epochs
        self.lr = lr
        self._torch_state: Optional[dict] = None
        self._in_dim: int = 0
        self._fallback_center: List[float] = []

    def _build_net(self, in_dim: int):
        import torch.nn as nn

        class _DenseAE(nn.Module):
            def __init__(self, d_in: int, d_hid: int, d_bot: int):
                super().__init__()
                self.net = nn.Sequential(
                    nn.Linear(d_in, d_hid),
                    nn.ReLU(),
                    nn.Linear(d_hid, d_bot),
                    nn.ReLU(),
                    nn.Linear(d_bot, d_hid),
                    nn.ReLU(),
                    nn.Linear(d_hid, d_in),
                )

            def forward(self, x):
                return self.net(x)

        return _DenseAE(in_dim, self.hidden_dim, self.bottleneck_dim)

    def _fit_transformed(self, X_scaled: List[List[float]]) -> None:
        self._in_dim = len(X_scaled[0])
        try:
            import torch
            import torch.nn as nn

            torch.manual_seed(self.random_state)
            device = torch.device('cuda' if torch.cuda.is_available() else 'cpu')
            net = self._build_net(self._in_dim).to(device)
            opt = torch.optim.Adam(net.parameters(), lr=self.lr)
            loss_fn = nn.MSELoss()
            xt = torch.tensor(X_scaled, dtype=torch.float32, device=device)

            net.train()
            for _ in range(self.epochs):
                opt.zero_grad()
                recon = net(xt)
                loss = loss_fn(recon, xt)
                loss.backward()
                opt.step()

            # Store CPU state_dict so pickle/load is device-agnostic
            self._torch_state = {k: v.detach().cpu() for k, v in net.state_dict().items()}
            self.backend = f'pytorch_autoencoder_{device.type}'
        except ImportError:
            self._torch_state = None
            self.backend = 'pure_python_mse'
            self._fallback_center = [
                statistics.mean([r[j] for r in X_scaled]) for j in range(self._in_dim)
            ]

    def _score_transformed(self, X_scaled: List[List[float]]) -> List[float]:
        if self._torch_state is not None:
            import torch
            net = self._build_net(self._in_dim)
            net.load_state_dict(self._torch_state)
            net.eval()
            with torch.no_grad():
                xt = torch.tensor(X_scaled, dtype=torch.float32)
                recon = net(xt)
                mse = torch.mean((xt - recon) ** 2, dim=1)
                return [float(v) for v in mse.tolist()]

        # Pure-Python MSE from normal centroid
        scores = []
        for row in X_scaled:
            mse = sum((row[j] - self._fallback_center[j]) ** 2 for j in range(len(row))) / max(len(row), 1)
            scores.append(mse)
        return scores
