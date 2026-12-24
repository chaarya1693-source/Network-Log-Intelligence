# ML Pipeline & Evaluation Methodology (Live Unsupervised)

## 1. Dual Feature Schemas (`ml/FEATURES.md`)
- **Schema v3.0.0 (`DeviceWindow`, 10-second per-device windows):** `flows_per_sec`, `bytes_per_sec`, `unique_dst_ips`, `unique_dst_ports`, `syn_count`, `failed_or_rst_ratio`, `dns_queries`, `tcp_ratio`, `udp_ratio`, `icmp_ratio`, `usb_connected_count`, `unique_domains`, `http_request_count`, `http_error_ratio`.
- **Schema v1.0.0 (`NetworkFlow`, per-flow 12 features):** `duration_ms`, `packets_fwd`, `packets_bwd`, `bytes_fwd`, `bytes_bwd`, `bytes_per_sec`, `packets_per_sec`, `fwd_packet_len_mean`, `bwd_packet_len_mean`, `syn_count`, `ack_count`, `dst_port`.

Models saved under an older `feature_schema_version` are ignored automatically when loading.

## 2. Preprocessing & Leakage-Resistant Splits (`ml/preprocessing.py`, `ml/train_live.py`)
- `FlowPreprocessor` applies `log1p` to rate and byte features followed by `StandardScaler` fitted strictly on the **training** split (`std = 1.0` for constant features).
- `ml/train_live.py` (`python -m ml.train_live --device <id|all>`) reads `DeviceWindow` records from SQLite using a strict **time-ordered train/validation/test split** (no random row shuffling, no cross-device leakage).
- Devices with fewer than `min_windows` (default `20` in `config/settings.yaml`) fall back to the `_global` trained model. Thresholds are selected solely on the validation split.

## 3. Unsupervised Models & F1-Weighted Ensemble (`ml/models/`)
All 5 detectors implement `BaseAnomalyModel` (`fit(X)`, `score(X)` where higher = more anomalous, `save`/`load` with `ModelVersion` metadata):
1. **Isolation Forest** (`ml/models/isolation_forest.py`)
2. **Dense Autoencoder** (`ml/models/autoencoder.py`, PyTorch on CPU/GPU with pure-Python fallback, scored by reconstruction error)
3. **Local Outlier Factor** (`ml/models/lof.py`, `novelty=True`)
4. **One-Class SVM** (`ml/models/ocsvm.py`, RBF kernel)
5. **Statistical Baseline** (`ml/models/statistical_baseline.py`, median/MAD z-score)

`AnomalyEnsemble` (`ml/models/ensemble.py`) converts each model's raw score to a percentile against its validation baseline distribution. When a valid `ml/reports/latest_eval.json` exists, models whose validation F1 is below `ml.ensemble_f1_floor` (default `0.2`) are excluded and the remaining models are weighted by their validation F1. Otherwise, all models contribute equally.

## 4. Retrain & Evaluate Workflow (`lab/mark_attack.py`, `ml/evaluate_live.py`)
1. **Retrain after schema changes:**
   ```powershell
   .venv\Scripts\python.exe -m ml.train_live --device all
   ```
2. **Record labeled lab intervals (evaluation only, never training):**
   ```powershell
   .venv\Scripts\python.exe -m lab.mark_attack start connection_burst NET:<mac>
   # run bounded loopback/private scenario from lab/load_generator.py
   .venv\Scripts\python.exe -m lab.mark_attack stop
   ```
   Intervals are appended to `lab/anomaly_log.csv` (`start,end,device,type`).
3. **Run time-ordered evaluation:**
   ```powershell
   .venv\Scripts\python.exe -m ml.evaluate_live --device all
   ```
   - Labels each `DeviceWindow` `1` if it overlaps an interval for that device, else `0`.
   - Refuses to report metrics when fewer than `ml.min_attack_windows` (default `3`) attack windows exist.
   - Fits unsupervised models strictly on normal training windows, searches the best F1 threshold **only** on the validation split, and reports precision, recall, F1, false-positive rate, confusion matrix, and PR curve on the held-out test split.
   - Saves JSON to `ml/reports/latest_eval.json` (displayed in the **Model Evaluation** panel on `/ai/`).
4. **Indicators, not verdicts:** Model outputs are indicators for human examination (`AIPrediction`, `RiskAssessment`, `SecurityAlert` with `status='UNDER_REVIEW'`).
