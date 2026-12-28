from pathlib import Path

import joblib
import numpy as np
import pandas as pd


project = Path(__file__).resolve().parents[1]
model_data = project / "data" / "processed" / "model_data"

training_file = model_data / "X_train_benign.csv"
test_file = model_data / "test_with_labels.csv"
model_file = model_data / "isolation_forest_tuned_10pct.joblib"

predictions_file = model_data / "tuned_test_predictions_10pct_with_risk.csv"

target_false_positive_rate = 0.10
chunk_size = 100_000


for file_path in (training_file, test_file, model_file):
    if not file_path.is_file():
        raise FileNotFoundError(f"Required file not found: {file_path}")


# Load the existing trained model. This script does not fit or retrain it.
model = joblib.load(model_file)
print(f"Loaded saved model: {model_file}")


# Re-create the BENIGN validation sample used by tune_threshold.py.
# Its scores provide the reference for the relative risk percentage.
random_generator = np.random.default_rng(123)
validation_samples = []

for chunk_number, chunk in enumerate(
    pd.read_csv(training_file, chunksize=chunk_size, low_memory=False)
):
    validation_mask = random_generator.random(len(chunk)) < 0.10
    validation_candidates = chunk.loc[validation_mask]

    validation_sample = validation_candidates.sample(
        frac=0.50,
        random_state=1000 + chunk_number,
    )

    if not validation_sample.empty:
        validation_samples.append(validation_sample)

if not validation_samples:
    raise ValueError("Could not create the BENIGN validation sample.")

X_validation = pd.concat(validation_samples, ignore_index=True)

# Larger values mean more unusual.
validation_scores = -model.score_samples(X_validation)
validation_scores_sorted = np.sort(validation_scores)

# Use the same 10% BENIGN validation false-positive target
# as the tuned model.
threshold = float(
    np.quantile(validation_scores, 1 - target_false_positive_rate)
)

print(f"Anomaly threshold: {threshold:.6f}")
print(f"Validation rows used as reference: {len(X_validation):,}")


# Score the test data in chunks to keep memory use manageable.
first_output_chunk = True
test_rows_scored = 0

for chunk in pd.read_csv(test_file, chunksize=chunk_size, low_memory=False):
    labels = chunk["Label"].astype("string").str.strip().fillna("UNKNOWN")
    X_test = chunk.drop(columns=["Label"])

    anomaly_scores = -model.score_samples(X_test)
    predicted_attack = anomaly_scores >= threshold

    # Relative percentile compared with BENIGN validation scores.
    # This is not the probability that a flow is an attack.
    risk_percent = (
        100.0
        * np.searchsorted(
            validation_scores_sorted,
            anomaly_scores,
            side="right",
        )
        / len(validation_scores_sorted)
    )

    results = pd.DataFrame(
        {
            "Label": labels.astype(str),
            "Actual": np.where(labels.ne("BENIGN"), "ATTACK", "BENIGN"),
            "Prediction": np.where(
                predicted_attack,
                "ANOMALY",
                "NORMAL",
            ),
            "Anomaly_Score": anomaly_scores,
            "Anomaly_Risk_Percent": np.round(risk_percent, 2),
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

print("\nScoring finished.")
print(f"New predictions with risk scores saved to: {predictions_file}")