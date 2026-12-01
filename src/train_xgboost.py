from pathlib import Path
import json

import joblib
import numpy as np
import pandas as pd
from sklearn.metrics import (
    accuracy_score,
    balanced_accuracy_score,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
    roc_curve,
)
from sklearn.model_selection import train_test_split
from xgboost import XGBClassifier


# Project folders and files
project = Path(__file__).resolve().parents[1]
processed = project / "data" / "processed"
model_data = processed / "model_data"
model_data.mkdir(parents=True, exist_ok=True)

input_file = processed / "network_flows_selected.csv"
model_file = model_data / "xgboost_binary.joblib"
metrics_file = model_data / "xgboost_metrics.json"
predictions_file = model_data / "xgboost_test_predictions.csv"

# Keep false alarms at or below 5% on the validation set.
maximum_validation_false_positive_rate = 0.05

if not input_file.is_file():
    raise FileNotFoundError(f"Dataset not found: {input_file}")

print(f"Reading labeled data from: {input_file}")
data = pd.read_csv(input_file, low_memory=False)

if "Label" not in data.columns:
    raise ValueError("The CSV must contain a column named Label.")

# BENIGN becomes 0; every attack label becomes 1.
labels = data["Label"].astype("string").str.strip().fillna("UNKNOWN")
y = labels.ne("BENIGN").to_numpy(dtype=np.int8)

# The label is removed so the model cannot use it as an input feature.
X = data.drop(columns=["Label"]).apply(pd.to_numeric, errors="coerce")
X = X.replace([np.inf, -np.inf], np.nan)

if X.isna().any().any():
    raise ValueError(
        "Some feature values are missing or non-numeric. "
        "Use the cleaned network_flows_selected.csv file."
    )

X = X.astype(np.float32)
feature_names = list(X.columns)

print(f"Rows: {len(X):,}")
print(f"Features: {len(feature_names)}")
print(f"Attack rows: {int(y.sum()):,}")
print(f"BENIGN rows: {int((y == 0).sum()):,}")

# Split by rows: 70% training, 15% validation, 15% test.
all_rows = np.arange(len(y))

train_rows, remaining_rows = train_test_split(
    all_rows,
    test_size=0.30,
    random_state=42,
    stratify=y,
)

validation_rows, test_rows = train_test_split(
    remaining_rows,
    test_size=0.50,
    random_state=42,
    stratify=y[remaining_rows],
)

# Keep every attack row in training, and sample up to 500,000 BENIGN rows.
# This limits the training job size while retaining the attack examples.
training_labels = y[train_rows]
attack_training_rows = train_rows[training_labels == 1]
benign_training_rows = train_rows[training_labels == 0]

random_generator = np.random.default_rng(42)
benign_limit = 500_000

if len(benign_training_rows) > benign_limit:
    benign_training_rows = random_generator.choice(
        benign_training_rows,
        size=benign_limit,
        replace=False,
    )

fit_rows = np.concatenate([attack_training_rows, benign_training_rows])
random_generator.shuffle(fit_rows)

print(f"Rows used for model training: {len(fit_rows):,}")
print(f"Validation rows: {len(validation_rows):,}")
print(f"Test rows: {len(test_rows):,}")

# Give attack examples extra weight during training.
number_of_benign = int((y[fit_rows] == 0).sum())
number_of_attacks = int((y[fit_rows] == 1).sum())
attack_weight = number_of_benign / max(number_of_attacks, 1)

model = XGBClassifier(
    objective="binary:logistic",
    eval_metric="logloss",
    tree_method="hist",
    n_estimators=100,
    max_depth=6,
    learning_rate=0.10,
    subsample=0.80,
    colsample_bytree=0.80,
    scale_pos_weight=attack_weight,
    n_jobs=4,
    random_state=42,
)

print("Training XGBoost...")
model.fit(X.iloc[fit_rows], y[fit_rows])

# Use validation data to choose the threshold with the highest attack recall
# while keeping the BENIGN false positive rate at or below 5%.
validation_scores = model.predict_proba(X.iloc[validation_rows])[:, 1]
false_positive_rates, attack_recalls, thresholds = roc_curve(
    y[validation_rows],
    validation_scores,
)

eligible = np.flatnonzero(
    (false_positive_rates <= maximum_validation_false_positive_rate)
    & np.isfinite(thresholds)
)

if len(eligible) == 0:
    raise RuntimeError("Could not find a threshold with validation FPR <= 5%.")

best_position = eligible[np.argmax(attack_recalls[eligible])]
chosen_threshold = float(thresholds[best_position])

validation_predictions = (
    validation_scores >= chosen_threshold
).astype(np.int8)

validation_tn, validation_fp, validation_fn, validation_tp = (
    confusion_matrix(
        y[validation_rows],
        validation_predictions,
        labels=[0, 1],
    ).ravel()
)

validation_fpr = validation_fp / max(validation_fp + validation_tn, 1)

print(f"Chosen threshold: {chosen_threshold:.6f}")
print(f"Validation false positive rate: {validation_fpr:.2%}")

# Evaluate once on the test split.
test_scores = model.predict_proba(X.iloc[test_rows])[:, 1]
test_predictions = (test_scores >= chosen_threshold).astype(np.int8)

tn, fp, fn, tp = confusion_matrix(
    y[test_rows],
    test_predictions,
    labels=[0, 1],
).ravel()

test_fpr = fp / max(fp + tn, 1)

metrics = {
    "model": "XGBoost binary classifier",
    "target": "BENIGN=0, all attacks=1",
    "threshold": chosen_threshold,
    "validation_false_positive_rate": validation_fpr,
    "test_rows": int(len(test_rows)),
    "true_positives": int(tp),
    "false_positives": int(fp),
    "true_negatives": int(tn),
    "false_negatives": int(fn),
    "precision": float(precision_score(y[test_rows], test_predictions, zero_division=0)),
    "recall": float(recall_score(y[test_rows], test_predictions, zero_division=0)),
    "f1_score": float(f1_score(y[test_rows], test_predictions, zero_division=0)),
    "accuracy": float(accuracy_score(y[test_rows], test_predictions)),
    "balanced_accuracy": float(
        balanced_accuracy_score(y[test_rows], test_predictions)
    ),
    "test_false_positive_rate": float(test_fpr),
    "feature_names": feature_names,
}

# Save the model, chosen threshold, and feature order together.
joblib.dump(
    {
        "model": model,
        "threshold": chosen_threshold,
        "feature_names": feature_names,
    },
    model_file,
)

predictions_table = pd.DataFrame(
    {
        "Actual": np.where(y[test_rows] == 1, "ATTACK", "BENIGN"),
        "Prediction": np.where(
            test_predictions == 1,
            "ATTACK",
            "BENIGN",
        ),
        "Attack_Score": test_scores,
    }
)

predictions_table.to_csv(predictions_file, index=False)
metrics_file.write_text(json.dumps(metrics, indent=2), encoding="utf-8")

print("\nFinished.")
print(f"Precision: {metrics['precision']:.4f}")
print(f"Attack detection (recall): {metrics['recall']:.4f}")
print(f"Accuracy: {metrics['accuracy']:.4f}")
print(f"Balanced accuracy: {metrics['balanced_accuracy']:.4f}")
print(f"Test false positive rate: {metrics['test_false_positive_rate']:.4f}")
print(f"Model saved to: {model_file}")
print(f"Metrics saved to: {metrics_file}")
print(f"Predictions saved to: {predictions_file}")