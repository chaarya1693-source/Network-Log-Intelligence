from pathlib import Path
import json

import joblib
import numpy as np
import pandas as pd
from sklearn.linear_model import LogisticRegression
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
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import StandardScaler


project = Path(__file__).resolve().parents[1]
processed = project / "data" / "processed"
model_data = processed / "model_data"
model_data.mkdir(parents=True, exist_ok=True)

input_file = processed / "network_flows_selected.csv"
model_file = model_data / "logistic_regression_binary.joblib"
metrics_file = model_data / "logistic_regression_metrics.json"
predictions_file = model_data / "logistic_regression_test_predictions.csv"

max_validation_fpr = 0.05
minimum_validation_recall = 0.95
benign_training_limit = 500_000

if not input_file.is_file():
    raise FileNotFoundError(f"Dataset not found: {input_file}")

print(f"Reading labeled data from: {input_file}")
data = pd.read_csv(input_file, low_memory=False)

if "Label" not in data.columns:
    raise ValueError("The CSV must contain a column named Label.")

# BENIGN becomes 0; every attack label becomes 1.
labels = data["Label"].astype("string").str.strip().fillna("UNKNOWN")
y = labels.ne("BENIGN").to_numpy(dtype=np.int8)

# Remove Label from model inputs.
X = data.drop(columns=["Label"]).apply(pd.to_numeric, errors="coerce")
X = X.replace([np.inf, -np.inf], np.nan)

if X.isna().any().any():
    raise ValueError(
        "Some feature values are missing or non-numeric. "
        "Use the cleaned network_flows_selected.csv file."
    )

X = X.astype(np.float32)

print(f"Rows: {len(X):,}")
print(f"Features: {len(X.columns)}")
print(f"Attack rows: {int(y.sum()):,}")
print(f"BENIGN rows: {int((y == 0).sum()):,}")

# Use 70% for training, 15% for validation, and 15% for testing.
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

# Keep all attack rows in training, and sample up to 500,000 BENIGN rows.
training_labels = y[train_rows]
attack_training_rows = train_rows[training_labels == 1]
benign_training_rows = train_rows[training_labels == 0]

random_generator = np.random.default_rng(42)

if len(benign_training_rows) > benign_training_limit:
    benign_training_rows = random_generator.choice(
        benign_training_rows,
        size=benign_training_limit,
        replace=False,
    )

fit_rows = np.concatenate([attack_training_rows, benign_training_rows])
random_generator.shuffle(fit_rows)

print(f"Rows used for model training: {len(fit_rows):,}")
print(f"Validation rows: {len(validation_rows):,}")
print(f"Test rows: {len(test_rows):,}")

# Scaling is important for Logistic Regression because the features
# have different numeric ranges.
model = make_pipeline(
    StandardScaler(),
    LogisticRegression(
        solver="lbfgs",
        class_weight="balanced",
        max_iter=300,
        tol=0.001,
        random_state=42,
        verbose=1,
    ),
)

print("Training Logistic Regression...")
model.fit(X.iloc[fit_rows], y[fit_rows])

# Choose a threshold using validation data:
# keep false positives <= 5%, aim for recall >= 95%,
# and choose the most precise threshold that meets both.
validation_scores = model.predict_proba(X.iloc[validation_rows])[:, 1]
fpr, recall, thresholds = roc_curve(
    y[validation_rows],
    validation_scores,
)

positive_count = int(y[validation_rows].sum())
negative_count = len(validation_rows) - positive_count

true_positives = recall * positive_count
false_positives = fpr * negative_count

validation_precision = np.divide(
    true_positives,
    true_positives + false_positives,
    out=np.zeros_like(true_positives),
    where=(true_positives + false_positives) > 0,
)

finite = np.isfinite(thresholds)
meets_all_targets = (
    (fpr <= max_validation_fpr)
    & (recall >= minimum_validation_recall)
    & finite
)

if np.any(meets_all_targets):
    candidates = np.flatnonzero(meets_all_targets)
    best_position = candidates[
        np.argmax(validation_precision[candidates])
    ]
    threshold_rule = (
        "Highest validation precision with recall >= 95% "
        "and false positive rate <= 5%"
    )
else:
    candidates = np.flatnonzero((fpr <= max_validation_fpr) & finite)

    if len(candidates) == 0:
        raise RuntimeError(
            "No threshold met the validation false-positive limit."
        )

    best_position = candidates[np.argmax(recall[candidates])]
    threshold_rule = (
        "No threshold met both targets; selected highest recall "
        "with false positive rate <= 5%"
    )

chosen_threshold = float(thresholds[best_position])
validation_predictions = (
    validation_scores >= chosen_threshold
).astype(np.int8)

val_tn, val_fp, val_fn, val_tp = confusion_matrix(
    y[validation_rows],
    validation_predictions,
    labels=[0, 1],
).ravel()

validation_fpr = val_fp / max(val_fp + val_tn, 1)
validation_recall_result = val_tp / max(val_tp + val_fn, 1)
validation_precision_result = val_tp / max(val_tp + val_fp, 1)

print(f"Threshold: {chosen_threshold:.6f}")
print(f"Threshold rule: {threshold_rule}")
print(f"Validation precision: {validation_precision_result:.4f}")
print(f"Validation recall: {validation_recall_result:.4f}")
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
    "model": "Logistic Regression binary classifier",
    "target": "BENIGN=0, all attacks=1",
    "threshold": chosen_threshold,
    "threshold_rule": threshold_rule,
    "validation_precision": float(validation_precision_result),
    "validation_recall": float(validation_recall_result),
    "validation_false_positive_rate": float(validation_fpr),
    "test_rows": int(len(test_rows)),
    "true_positives": int(tp),
    "false_positives": int(fp),
    "true_negatives": int(tn),
    "false_negatives": int(fn),
    "precision": float(
        precision_score(y[test_rows], test_predictions, zero_division=0)
    ),
    "recall": float(
        recall_score(y[test_rows], test_predictions, zero_division=0)
    ),
    "f1_score": float(
        f1_score(y[test_rows], test_predictions, zero_division=0)
    ),
    "accuracy": float(accuracy_score(y[test_rows], test_predictions)),
    "balanced_accuracy": float(
        balanced_accuracy_score(y[test_rows], test_predictions)
    ),
    "test_false_positive_rate": float(test_fpr),
    "feature_names": list(X.columns),
}

joblib.dump(
    {
        "model": model,
        "threshold": chosen_threshold,
        "feature_names": list(X.columns),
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

print("\nLogistic Regression finished.")
print(f"Precision: {metrics['precision']:.4f}")
print(f"Attack detection (recall): {metrics['recall']:.4f}")
print(f"Accuracy: {metrics['accuracy']:.4f}")
print(f"Balanced accuracy: {metrics['balanced_accuracy']:.4f}")
print(f"Test false positive rate: {metrics['test_false_positive_rate']:.4f}")
print(f"Model saved to: {model_file}")
print(f"Metrics saved to: {metrics_file}")
print(f"Predictions saved to: {predictions_file}")