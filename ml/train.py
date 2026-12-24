"""
ml/train.py -- Entrypoint delegating to ml.train_live for live unsupervised training.
"""
from __future__ import annotations

import argparse

from ml.train_live import train_live


def main() -> None:
    parser = argparse.ArgumentParser(description='Train live unsupervised anomaly models')
    parser.add_argument('--device', default='all', help='Device ID or "all"')
    parser.add_argument('--min-windows', type=int, default=None)
    args = parser.parse_args()
    res = train_live(device_arg=args.device, min_windows=args.min_windows)
    print(f"Trained live models: status={res['status']} scopes={res.get('trained_scopes', [])}")


if __name__ == '__main__':
    main()
