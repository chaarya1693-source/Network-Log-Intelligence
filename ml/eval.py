"""
ml/eval.py -- Evaluation metrics, PR curves, confusion matrices, PNG/JSON reports,
and local MLflow tracking (with pure-Python PNG & run-log fallbacks).
"""
from __future__ import annotations

import json
import struct
import time
import zlib
from pathlib import Path
from typing import Dict, List, Optional, Tuple


def compute_classification_metrics(
    y_true: List[int],
    y_pred: List[int],
    scores: Optional[List[float]] = None,
) -> dict:
    """
    Compute precision, recall, F1 (positive & macro), FPR, confusion matrix,
    and precision-recall curve points. Never reports accuracy alone.
    """
    tp = sum(1 for yt, yp in zip(y_true, y_pred) if yt == 1 and yp == 1)
    fp = sum(1 for yt, yp in zip(y_true, y_pred) if yt == 0 and yp == 1)
    tn = sum(1 for yt, yp in zip(y_true, y_pred) if yt == 0 and yp == 0)
    fn = sum(1 for yt, yp in zip(y_true, y_pred) if yt == 1 and yp == 0)

    precision_pos = tp / (tp + fp) if (tp + fp) > 0 else 0.0
    recall_pos = tp / (tp + fn) if (tp + fn) > 0 else 0.0
    f1_pos = (
        2 * precision_pos * recall_pos / (precision_pos + recall_pos)
        if (precision_pos + recall_pos) > 0 else 0.0
    )

    precision_neg = tn / (tn + fn) if (tn + fn) > 0 else 0.0
    recall_neg = tn / (tn + fp) if (tn + fp) > 0 else 0.0
    f1_neg = (
        2 * precision_neg * recall_neg / (precision_neg + recall_neg)
        if (precision_neg + recall_neg) > 0 else 0.0
    )

    macro_f1 = (f1_pos + f1_neg) / 2.0
    fpr = fp / (fp + tn) if (fp + tn) > 0 else 0.0

    pr_curve: List[Dict[str, float]] = []
    if scores and len(scores) == len(y_true):
        thresholds = sorted(set(round(s, 4) for s in scores), reverse=True)[:25]
        for th in thresholds:
            preds_th = [1 if s >= th else 0 for s in scores]
            t_p = sum(1 for yt, yp in zip(y_true, preds_th) if yt == 1 and yp == 1)
            f_p = sum(1 for yt, yp in zip(y_true, preds_th) if yt == 0 and yp == 1)
            f_n = sum(1 for yt, yp in zip(y_true, preds_th) if yt == 1 and yp == 0)
            p = t_p / (t_p + f_p) if (t_p + f_p) > 0 else 1.0
            r = t_p / (t_p + f_n) if (t_p + f_n) > 0 else 0.0
            pr_curve.append({'threshold': th, 'precision': round(p, 4), 'recall': round(r, 4)})

    return {
        'support': len(y_true),
        'positives': sum(1 for y in y_true if y == 1),
        'negatives': sum(1 for y in y_true if y == 0),
        'precision': round(precision_pos, 4),
        'recall': round(recall_pos, 4),
        'f1_positive': round(f1_pos, 4),
        'f1_benign': round(f1_neg, 4),
        'macro_f1': round(macro_f1, 4),
        'false_positive_rate': round(fpr, 4),
        'confusion_matrix': {'tn': tn, 'fp': fp, 'fn': fn, 'tp': tp},
        'pr_curve': pr_curve,
    }


def _write_minimal_png(path: Path, width: int = 120, height: int = 80) -> None:
    """Write a valid 1-color PNG when matplotlib is not installed."""
    def _chunk(tag: bytes, data: bytes) -> bytes:
        crc = zlib.crc32(tag + data) & 0xFFFFFFFF
        return struct.pack('>I', len(data)) + tag + data + struct.pack('>I', crc)

    raw_rows = b''.join(b'\x00' + (b'\x1e\x24\x39' * width) for _ in range(height))
    png = (
        b'\x89PNG\r\n\x1a\n'
        + _chunk(b'IHDR', struct.pack('>IIBBBBB', width, height, 8, 2, 0, 0, 0))
        + _chunk(b'IDAT', zlib.compress(raw_rows))
        + _chunk(b'IEND', b'')
    )
    path.write_bytes(png)


def save_evaluation_report(
    run_id: str,
    model_name: str,
    metrics: dict,
    inference_seconds: float,
    extra: Optional[dict] = None,
    reports_root: Optional[Path] = None,
) -> Path:
    """
    Save JSON metrics + confusion-matrix/PR PNG under ml/reports/<run_id>/,
    and log run metadata to local MLflow (or mlruns/ JSON fallback).
    """
    root = reports_root or (Path(__file__).resolve().parent / 'reports')
    out_dir = root / run_id
    out_dir.mkdir(parents=True, exist_ok=True)

    payload = {
        'run_id': run_id,
        'model_name': model_name,
        'inference_seconds': round(inference_seconds, 6),
        'metrics': metrics,
        'extra': extra or {},
    }
    json_path = out_dir / 'metrics.json'
    json_path.write_text(json.dumps(payload, indent=2), encoding='utf-8')

    png_path = out_dir / 'evaluation.png'
    try:
        import matplotlib
        matplotlib.use('Agg')
        import matplotlib.pyplot as plt  # type: ignore[import]

        fig, axes = plt.subplots(1, 2, figsize=(8, 3.5))
        cm = metrics.get('confusion_matrix', {})
        mat = [[cm.get('tn', 0), cm.get('fp', 0)], [cm.get('fn', 0), cm.get('tp', 0)]]
        axes[0].imshow(mat, cmap='Blues')
        axes[0].set_title(f"{model_name} Confusion Matrix")
        axes[0].set_xticks([0, 1], ['Pred 0', 'Pred 1'])
        axes[0].set_yticks([0, 1], ['True 0', 'True 1'])
        for i in range(2):
            for j in range(2):
                axes[0].text(j, i, str(mat[i][j]), ha='center', va='center')

        pr = metrics.get('pr_curve', [])
        if pr:
            axes[1].plot([p['recall'] for p in pr], [p['precision'] for p in pr], marker='o')
        axes[1].set_title('Precision-Recall Curve')
        axes[1].set_xlabel('Recall')
        axes[1].set_ylabel('Precision')
        fig.tight_layout()
        fig.savefig(png_path, dpi=100)
        plt.close(fig)
    except ImportError:
        _write_minimal_png(png_path)

    # Local MLflow tracking (file store)
    mlruns_dir = Path(__file__).resolve().parent.parent / 'mlruns'
    mlruns_dir.mkdir(parents=True, exist_ok=True)
    try:
        import mlflow  # type: ignore[import]
        mlflow.set_tracking_uri(mlruns_dir.as_uri())
        mlflow.set_experiment('forensics_stage3')
        with mlflow.start_run(run_name=run_id):
            mlflow.log_param('model_name', model_name)
            for k in ('precision', 'recall', 'f1_positive', 'macro_f1', 'false_positive_rate'):
                if k in metrics:
                    mlflow.log_metric(k, float(metrics[k]))
            mlflow.log_metric('inference_seconds', float(inference_seconds))
            mlflow.log_artifact(str(json_path))
    except ImportError:
        (mlruns_dir / f'{run_id}.json').write_text(json.dumps(payload, indent=2), encoding='utf-8')
    except Exception:
        (mlruns_dir / f'{run_id}.json').write_text(json.dumps(payload, indent=2), encoding='utf-8')

    return out_dir


# ---------------------------------------------------------------------------
# Live Evaluation against lab/anomaly_log.csv (EVALUATION ONLY, never training)
# ---------------------------------------------------------------------------

def load_anomaly_log(csv_path: str | Path) -> List[dict]:
    """
    Read lab/anomaly_log.csv with columns: start, end, device, type.
    These labels are strictly for evaluation, NEVER for training.
    """
    import csv
    from datetime import datetime, timezone

    path = Path(csv_path)
    if not path.exists():
        return []

    rows: List[dict] = []
    with open(path, 'r', encoding='utf-8', newline='') as f:
        reader = csv.DictReader(f)
        for r in reader:
            s_raw = (r.get('start') or '').strip()
            e_raw = (r.get('end') or '').strip()
            if not s_raw or not e_raw:
                continue
            dt_s = datetime.fromisoformat(s_raw.replace('Z', '+00:00'))
            dt_e = datetime.fromisoformat(e_raw.replace('Z', '+00:00'))
            if dt_s.tzinfo is None:
                dt_s = dt_s.replace(tzinfo=timezone.utc)
            if dt_e.tzinfo is None:
                dt_e = dt_e.replace(tzinfo=timezone.utc)
            rows.append({
                'start': dt_s,
                'end': dt_e,
                'device': (r.get('device') or '').strip(),
                'type': (r.get('type') or '').strip(),
            })
    return rows


def evaluate_against_anomaly_log(
    windows: list,
    models: list,
    ensemble,
    anomaly_log_path: str | Path,
    reports_root: Optional[Path] = None,
) -> dict:
    """
    Evaluate each unsupervised model and the ensemble against `lab/anomaly_log.csv`.
    Writes a comparison JSON + Markdown table under ml/reports/.
    """
    from datetime import datetime, timezone
    from ml.behavior import window_dict_to_vector

    intervals = load_anomaly_log(anomaly_log_path)
    X = [window_dict_to_vector(w.features) for w in windows]
    y_true: List[int] = []
    for w in windows:
        dev_id = w.device.device_id if getattr(w, 'device', None) else ''
        is_atk = 0
        for iv in intervals:
            dev_match = (not iv['device']) or (iv['device'] == dev_id) or (iv['device'] == 'all')
            if dev_match and w.window_end >= iv['start'] and w.window_start <= iv['end']:
                is_atk = 1
                break
        y_true.append(is_atk)

    comparison: Dict[str, dict] = {}
    for m in models:
        preds, scores = m.predict(X)
        comparison[m.model_name] = compute_classification_metrics(y_true, preds, scores=scores)

    ens_out = ensemble.score_windows(X)
    ens_preds = [1 if r['is_anomalous'] else 0 for r in ens_out]
    ens_scores = [r['ensemble_percentile'] for r in ens_out]
    comparison['Ensemble'] = compute_classification_metrics(y_true, ens_preds, scores=ens_scores)

    root = reports_root or (Path(__file__).resolve().parent / 'reports')
    run_id = f"eval_{datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')}"
    out_dir = root / run_id
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / 'comparison.json').write_text(json.dumps(comparison, indent=2), encoding='utf-8')

    md_lines = [
        "| Model | Precision | Recall | F1 (Pos) | Macro F1 | FPR | TN | FP | FN | TP |",
        "|---|---|---|---|---|---|---|---|---|---|",
    ]
    for name, met in comparison.items():
        cm = met['confusion_matrix']
        md_lines.append(
            f"| {name} | {met['precision']:.4f} | {met['recall']:.4f} | {met['f1_positive']:.4f} | "
            f"{met['macro_f1']:.4f} | {met['false_positive_rate']:.4f} | "
            f"{cm['tn']} | {cm['fp']} | {cm['fn']} | {cm['tp']} |"
        )
    (out_dir / 'comparison.md').write_text('\n'.join(md_lines) + '\n', encoding='utf-8')

    return {'run_id': run_id, 'report_dir': str(out_dir), 'comparison': comparison}

