"""
tests/test_stage3_ai.py -- Phase 3 Unsupervised Models, 10s DeviceWindow Features,
Preprocessing, Live Training, Anomaly Log Evaluation, and Malware Indicator tests.
"""
from datetime import datetime, timedelta, timezone
from pathlib import Path
import json
import pytest
from django.test import Client

from ml.behavior import (
    WINDOW_FEATURE_NAMES,
    WINDOW_SCHEMA_VERSION,
    build_and_persist_device_windows,
    extract_behavior_windows,
    window_dict_to_vector,
)
from ml.data.schema import FEATURE_NAMES, network_flow_to_features
from ml.eval import evaluate_against_anomaly_log
from ml.models.autoencoder import AutoencoderDetector
from ml.models.ensemble import AnomalyEnsemble
from ml.models.isolation_forest import IsolationForestDetector
from ml.models.lof import LOFDetector
from ml.models.ocsvm import OCSVMDetector
from ml.models.statistical_baseline import StatisticalBaselineDetector
from ml.preprocessing import FlowPreprocessor
from ml.train_live import load_models_for_device, train_live


def test_preprocessor_and_all_five_models_fit_score_save_load(tmp_path):
    """Test FlowPreprocessor (log1p+StandardScaler) and fit/score/save/load for all 5 models."""
    normal_X = [
        [0.5, 500.0 + i * 10, 2.0, 2.0, 1.0, 0.0, 1.0, 0.8, 0.2, 0.0, 0.0, 1.0, 1.0, 0.0]
        for i in range(25)
    ]
    val_X = [
        [0.6, 520.0 + i * 5, 2.0, 2.0, 1.0, 0.0, 1.0, 0.8, 0.2, 0.0, 0.0, 1.0, 1.0, 0.0]
        for i in range(10)
    ]
    anom_X = [
        [25.0, 500000.0, 40.0, 100.0, 50.0, 0.9, 30.0, 1.0, 0.0, 0.0, 1.0, 25.0, 20.0, 0.8]
    ]

    prep = FlowPreprocessor(log1p_indices=[0, 1])
    scaled = prep.fit_transform(normal_X)
    assert len(scaled) == 25
    assert len(scaled[0]) == len(WINDOW_FEATURE_NAMES)

    classes = [
        IsolationForestDetector,
        AutoencoderDetector,
        LOFDetector,
        OCSVMDetector,
        StatisticalBaselineDetector,
    ]
    loaded_models = []
    for cls in classes:
        m = cls(random_state=42)
        m.fit(normal_X)
        m.set_threshold_from_validation(val_X, percentile=95.0)
        s_norm = m.score(val_X)
        s_anom = m.score(anom_X)
        assert s_anom[0] > max(s_norm), f"{cls.model_name} failed to score anomaly higher"

        save_dir = tmp_path / cls.model_name
        m.save(save_dir, feature_schema_version=WINDOW_SCHEMA_VERSION, model_version="test-v1")
        assert (save_dir / "metadata.json").exists()
        reloaded = cls.load(save_dir)
        assert reloaded.score(anom_X) == s_anom
        loaded_models.append(reloaded)

    ens = AnomalyEnsemble(loaded_models, threshold_percentile=90.0)
    res = ens.score_windows(anom_X)
    assert len(res) == 1
    assert res[0]["ensemble_percentile"] >= 90.0
    assert res[0]["is_anomalous"] is True
    assert "top deviating features" in res[0]["reason"]


@pytest.mark.django_db
def test_train_live_and_evaluate_against_anomaly_log(tmp_path):
    """Test DeviceWindow materialization, train_live (per-device + global fallback), and eval."""
    from database_app.models import Device, DeviceWindow, ModelVersion, NetworkFlow

    dev = Device.objects.create(device_id="NET:aa:bb:cc:dd:ee:01", device_type="network_host")
    t0 = datetime(2026, 12, 15, 10, 0, 0, tzinfo=timezone.utc)

    # Create 24 normal 10s buckets + 2 anomalous 10s buckets
    for i in range(26):
        is_anom = i >= 24
        n_flows = 1 if not is_anom else 12
        for j in range(n_flows):
            NetworkFlow.objects.create(
                device=dev,
                src_ip="192.168.137.10",
                dst_ip=f"198.51.100.{j + 1}",
                src_port=50000 + j,
                dst_port=443 + j,
                protocol="TCP",
                flow_start=t0 + timedelta(seconds=i * 10 + 1),
                duration_seconds=0.5,
                packets_fwd=2,
                bytes_fwd=300 if not is_anom else 50000,
                packets_bwd=2,
                bytes_bwd=400,
                tcp_flags="SYN,RST" if is_anom else "SYN,ACK",
                state="closed" if is_anom else "established",
            )

    windows = build_and_persist_device_windows(device=dev, window_seconds=10)
    assert len(windows) == 26
    assert len(window_dict_to_vector(windows[0].features)) == len(WINDOW_FEATURE_NAMES)

    # Train per-device (min_windows=20)
    models_dir = tmp_path / "saved_models"
    res = train_live(device_arg="all", models_dir=models_dir, min_windows=20, persist_db=True)
    assert res["status"] == "ok"
    assert res["details"][dev.device_id]["mode"] == "per_device"
    assert ModelVersion.objects.filter(model_name__contains=dev.device_id).count() == 5

    loaded = load_models_for_device(dev.device_id, models_dir=models_dir)
    assert len(loaded) == 5

    # Fallback to _global for an unseen device
    fallback = load_models_for_device("NET:unseen", models_dir=models_dir)
    assert len(fallback) == 5

    # Evaluation against lab/anomaly_log.csv (EVALUATION ONLY)
    anomaly_csv = tmp_path / "anomaly_log.csv"
    a_start = (t0 + timedelta(seconds=24 * 10)).isoformat()
    a_end = (t0 + timedelta(seconds=26 * 10)).isoformat()
    anomaly_csv.write_text(
        f"start,end,device,type\n{a_start},{a_end},{dev.device_id},large_upload\n",
        encoding="utf-8",
    )

    all_wins = list(DeviceWindow.objects.filter(device=dev).order_by("window_start"))
    ens = AnomalyEnsemble(loaded, threshold_percentile=90.0)
    eval_res = evaluate_against_anomaly_log(
        all_wins, loaded, ens, anomaly_csv, reports_root=tmp_path / "reports"
    )
    rdir = Path(eval_res["report_dir"])
    assert (rdir / "comparison.json").exists()
    assert (rdir / "comparison.md").exists()
    assert "Ensemble" in eval_res["comparison"]
    assert "confusion_matrix" in eval_res["comparison"]["Ensemble"]


@pytest.mark.django_db
def test_behavior_windows_and_ai_dashboard():
    """Test behavior extraction and /ai/ review UI."""
    from forensics_core.ingest import ingest_event
    from database_app.models import AIPrediction, NetworkFlow, RiskAssessment, SecurityAlert

    t0 = datetime(2026, 12, 1, 9, 0, 0, tzinfo=timezone.utc)
    e1, _ = ingest_event({
        "event_timestamp": t0,
        "event_type": "file_download_observed",
        "source": "watched_downloads",
        "description": "Downloaded test file",
        "source_record_id": "beh-1",
        "collector_name": "FileCollector",
        "metadata": {},
    })
    nf = NetworkFlow.objects.create(
        src_ip="192.168.137.15", dst_ip="198.51.100.1", src_port=40000, dst_port=443,
        protocol="TCP", flow_start=t0 + timedelta(seconds=10), duration_seconds=2.0,
        packets_fwd=5, bytes_fwd=500, state="syn_sent",
    )
    assert len(network_flow_to_features(nf)) == len(FEATURE_NAMES)

    windows = extract_behavior_windows([e1], [nf], window_minutes=5)
    assert len(windows) == 1
    assert windows[0]["install_or_download_count"] == 1

    risk = RiskAssessment.objects.create(
        asset="192.168.137.15", detector="AnomalyEnsemble", score=72.0, level="medium"
    )
    alert = SecurityAlert.objects.create(
        alert_type="LIVE_ANOMALY_INDICATOR",
        detector="AnomalyEnsemble",
        affected_asset="192.168.137.15",
        severity="medium",
        reason="Test anomaly",
        status="UNDER_REVIEW",
    )
    pred = AIPrediction.objects.create(
        model_name="IsolationForest", event=e1, flow=nf, score=0.91, label="SUSPICIOUS"
    )

    client = Client()
    from django.contrib.auth import get_user_model
    client.force_login(get_user_model().objects.create_user(username="t_ai"))
    assert client.get("/ai/").status_code == 200
    r_rev = client.post(
        f"/ai/alerts/{alert.alert_id}/review/",
        data={"status": "escalated", "reviewed_by": "analyst"},
    )
    assert r_rev.status_code == 302
    alert.refresh_from_db()
    assert alert.status == "escalated"

    r_pred = client.post(
        f"/ai/predictions/{pred.prediction_id}/review/",
        data={"status": "confirmed", "reviewed_by": "analyst"},
    )
    assert r_pred.status_code == 302
    pred.refresh_from_db()
    assert pred.status == "confirmed"
    assert risk.id is not None


def test_old_schema_models_are_ignored(tmp_path):
    """Saved models with an outdated feature_schema_version must be ignored."""
    m = IsolationForestDetector(random_state=42)
    X = [
        [0.5, 500.0 + i * 10, 2.0, 2.0, 1.0, 0.0, 1.0, 0.8, 0.2, 0.0, 0.0, 1.0, 1.0, 0.0]
        for i in range(12)
    ]
    m.fit(X)
    save_dir = tmp_path / "NET_old" / m.model_name
    m.save(save_dir, feature_schema_version="2.0.0", model_version="old-v2")
    assert load_models_for_device("NET:old", models_dir=tmp_path) == []


def test_mark_attack_and_bounded_lab_scenarios(tmp_path):
    """Test mark_attack start/stop CSV recording and lab-only target refusal."""
    from lab.load_generator import run_connection_burst, run_many_destinations
    from lab.mark_attack import start_mark, stop_mark

    marker = tmp_path / ".active.json"
    log_csv = tmp_path / "anomaly_log.csv"
    t0 = datetime(2026, 12, 10, 12, 0, 0, tzinfo=timezone.utc)
    start_mark("connection_burst", "NET:test", marker_path=marker, now=t0)
    row = stop_mark(marker_path=marker, log_path=log_csv, now=t0 + timedelta(seconds=30))
    assert row["type"] == "connection_burst"
    assert log_csv.exists()
    content = log_csv.read_text(encoding="utf-8")
    assert "start,end,device,type" in content
    assert "connection_burst" in content

    with pytest.raises(ValueError):
        run_connection_burst("8.8.8.8", 80, count=5)
    with pytest.raises(ValueError):
        run_many_destinations([("127.0.0.1", 80), ("1.1.1.1", 443)])


@pytest.mark.django_db
def test_evaluate_live_refuses_insufficient_and_succeeds_with_labels(tmp_path):
    """evaluate_live refuses below min_attack_windows and computes test metrics when sufficient."""
    from database_app.models import Device, DeviceWindow
    from ml.evaluate_live import evaluate_live
    from ml.models.ensemble import load_eval_weights

    dev = Device.objects.create(device_id="NET:eval01", device_type="network_host")
    t0 = datetime(2026, 12, 10, 10, 0, 0, tzinfo=timezone.utc)

    # 40 windows: 0..23 normal, 24..26 attack (val), 27..35 normal, 36..39 attack (test)
    for i in range(40):
        is_atk = (24 <= i <= 26) or (36 <= i <= 39)
        feats = {
            'flows_per_sec': 25.0 if is_atk else 0.5,
            'bytes_per_sec': 400000.0 if is_atk else (450.0 + i * 5),
            'unique_dst_ips': 30.0 if is_atk else 2.0,
            'unique_dst_ports': 60.0 if is_atk else 2.0,
            'syn_count': 40.0 if is_atk else 1.0,
            'failed_or_rst_ratio': 0.9 if is_atk else 0.0,
            'dns_queries': 15.0 if is_atk else 1.0,
            'tcp_ratio': 1.0 if is_atk else 0.8,
            'udp_ratio': 0.0 if is_atk else 0.2,
            'icmp_ratio': 0.0,
            'usb_connected_count': 0.0,
            'unique_domains': 20.0 if is_atk else 1.0,
            'http_request_count': 12.0 if is_atk else 1.0,
            'http_error_ratio': 0.7 if is_atk else 0.0,
        }
        DeviceWindow.objects.create(
            device=dev,
            window_start=t0 + timedelta(seconds=i * 10),
            window_end=t0 + timedelta(seconds=(i + 1) * 10),
            window_seconds=10,
            features=feats,
        )

    out_json = tmp_path / "latest_eval.json"
    empty_csv = tmp_path / "empty.csv"
    empty_csv.write_text("start,end,device,type\n", encoding="utf-8")

    refused = evaluate_live(
        device_arg=dev.device_id,
        anomaly_log_path=empty_csv,
        output_path=out_json,
        min_attack_windows=3,
    )
    assert refused["status"] == "insufficient_labels"

    labeled_csv = tmp_path / "labeled.csv"
    labeled_csv.write_text(
        "start,end,device,type\n"
        f"{(t0 + timedelta(seconds=240)).isoformat()},{(t0 + timedelta(seconds=265)).isoformat()},{dev.device_id},burst\n"
        f"{(t0 + timedelta(seconds=360)).isoformat()},{(t0 + timedelta(seconds=395)).isoformat()},{dev.device_id},burst\n",
        encoding="utf-8",
    )
    ok_res = evaluate_live(
        device_arg=dev.device_id,
        anomaly_log_path=labeled_csv,
        output_path=out_json,
        min_attack_windows=3,
        f1_floor=0.2,
    )
    assert ok_res["status"] == "ok"
    assert ok_res["attack_windows"] >= 3
    assert "Ensemble" in ok_res["models"]
    assert "pr_curve" in ok_res["models"]["Ensemble"]["test_metrics"]

    weights = load_eval_weights(out_json, f1_floor=0.2)
    assert isinstance(weights, dict)
    assert len(weights) == 5
