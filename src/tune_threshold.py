from pathlib import Path
import json

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest


project = Path(__file__).resolve().parents[1]
model_data = project / "data" / "processed" / "model_data"

training_file = model_data / "X_train_benign.csv"
test_file = model_data / "test_with_labels.csv"

model_file = model_data / "isolation_forest_tuned_10pct.joblib"
predictions_file = model_data / "tuned_test_predictions_10pct.csv"
metrics_file = model_data / "tuned_evaluation_metrics_10pct.json"

# Starting point: allow about 5% of BENIGN validation rows to be flagged.
target_false_positive_rate = 0.10

if not training_file.is_file():
    raise FileNotFoundError(f"Training file not found: {training_file}")

if not test_file.is_file():
    raise FileNotFoundError(f"Test file not found: {test_file}")


# Split the BENIGN training file into separate fit and validation samples.
# Validation rows are kept separate from the rows used to fit this model.
random_generator = np.random.default_rng(123)
fit_samples = []
validation_samples = []

for chunk_number, chunk in enumerate(
    pd.read_csv(training_file, chunksize=100_000, low_memory=False)
):
    validation_mask = random_generator.random(len(chunk)) < 0.10

    validation_candidates = chunk.loc[validation_mask]
    fit_candidates = chunk.loc[~validation_mask]

    # Keep about half of the validation candidates to limit memory use.
    validation_sample = validation_candidates.sample(
        frac=0.50,
        random_state=1000 + chunk_number,
    )

    # Take a manageable sample for model fitting.
    fit_sample = fit_candidates.sample(
        frac=0.061,
        random_state=2000 + chunk_number,
    )

    if not validation_sample.empty:
        validation_samples.append(validation_sample)

    if not fit_sample.empty:
        fit_samples.append(fit_sample)


if not fit_samples or not validation_samples:
    raise ValueError("Could not create the fit and validation samples.")

X_fit = pd.concat(fit_samples, ignore_index=True)
X_validation = pd.concat(validation_samples, ignore_index=True)

print(f"Rows used to fit the new model: {len(X_fit):,}")
print(f"BENIGN validation rows: {len(X_validation):,}")

# Fit a new Isolation Forest using BENIGN rows only.
model = IsolationForest(
    n_estimators=100,
    contamination="auto",
    random_state=42,
    n_jobs=-1,
)

model.fit(X_fit)
joblib.dump(model, model_file)
print(f"New model saved to: {model_file}")

# The raw score is lower for more abnormal rows.
# Reverse it so a higher score means more anomalous.
validation_scores = -model.score_samples(X_validation)

# Set the threshold using only BENIGN validation data.
threshold = float(
    np.quantile(validation_scores, 1 - target_false_positive_rate)
)

validation_flagged_rate = float((validation_scores >= threshold).mean())

print(f"Chosen anomaly threshold: {threshold:.6f}")
print(
    "BENIGN validation rows flagged: "
    f"{validation_flagged_rate:.2%}"
)


# Evaluate on the held-out test rows in chunks.
first_output_chunk = True
test_rows_scored = 0

true_positives = 0
false_positives = 0
true_negatives = 0
false_negatives = 0

for chunk_number, chunk in enumerate(
    pd.read_csv(test_file, chunksize=100_000, low_memory=False),
    start=1,
):
    labels = chunk["Label"].astype("string").str.strip().fillna("UNKNOWN")
    X_test = chunk.drop(columns=["Label"])

    anomaly_scores = -model.score_samples(X_test)
    predicted_attack = anomaly_scores >= threshold

    # For evaluation, BENIGN is normal and every other label is an attack.
    actual_attack = labels.ne("BENIGN").to_numpy(dtype=bool)

    true_positives += int(
        np.logical_and(predicted_attack, actual_attack).sum()
    )
    false_positives += int(
        np.logical_and(predicted_attack, ~actual_attack).sum()
    )
    true_negatives += int(
        np.logical_and(~predicted_attack, ~actual_attack).sum()
    )
    false_negatives += int(
        np.logical_and(~predicted_attack, actual_attack).sum()
    )

    results = pd.DataFrame(
        {
            "Label": labels.astype(str),
            "Actual": np.where(actual_attack, "ATTACK", "BENIGN"),
            "Prediction": np.where(
                predicted_attack, "ANOMALY", "NORMAL"
            ),
            "Anomaly_Score": anomaly_scores,
        }
    )

    results.to_csv(
        predictions_file,
        index=False,
        mode="w" if first_output_chunk else "a",
        header=first_output_chunk,
    )

    first_output_chunk = False
    test_rows_scored += len(chunk)
    print(f"Test rows scored so far: {test_rows_scored:,}")


precision = (
    true_positives / (true_positives + false_positives)
    if true_positives + false_positives
    else 0.0
)

recall = (
    true_positives / (true_positives + false_negatives)
    if true_positives + false_negatives
    else 0.0
)

f1_score = (
    2 * precision * recall / (precision + recall)
    if precision + recall
    else 0.0
)

accuracy = (
    (true_positives + true_negatives) / test_rows_scored
    if test_rows_scored
    else 0.0
)

false_positive_rate = (
    false_positives / (false_positives + true_negatives)
    if false_positives + true_negatives
    else 0.0
)

metrics = {
    "target_validation_false_positive_rate": target_false_positive_rate,
    "observed_validation_false_positive_rate": validation_flagged_rate,
    "anomaly_threshold": threshold,
    "fit_sample_rows": len(X_fit),
    "validation_rows": len(X_validation),
    "test_rows_scored": test_rows_scored,
    "true_positives": true_positives,
    "false_positives": false_positives,
    "true_negatives": true_negatives,
    "false_negatives": false_negatives,
    "precision": precision,
    "recall": recall,
    "f1_score": f1_score,
    "accuracy": accuracy,
    "false_positive_rate": false_positive_rate,
    "model_file": str(model_file),
    "predictions_file": str(predictions_file),
}

metrics_file.write_text(json.dumps(metrics, indent=2), encoding="utf-8")

print("\nTuned evaluation finished.")
print(f"Precision: {precision:.4f}")
print(f"Recall: {recall:.4f}")
print(f"F1 score: {f1_score:.4f}")
print(f"Accuracy: {accuracy:.4f}")
print(f"False positive rate: {false_positive_rate:.4f}")
print(f"Metrics saved to: {metrics_file}")
print(f"Predictions saved to: {predictions_file}")