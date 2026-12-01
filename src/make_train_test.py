from pathlib import Path
from collections import Counter
import json

import numpy as np
import pandas as pd

project = Path(__file__).resolve().parents[1]
input_file = project / "data" / "processed" / "network_flows_selected.csv"
output_folder = project / "data" / "processed" / "model_data"

output_folder.mkdir(parents=True, exist_ok=True)

train_file = output_folder / "X_train_benign.csv"
test_file = output_folder / "test_with_labels.csv"
report_file = output_folder / "split_report.json"

if not input_file.is_file():
    raise FileNotFoundError(f"Input file not found: {input_file}")

random_generator = np.random.default_rng(42)

first_train_chunk = True
first_test_chunk = True

rows_seen = 0
training_rows = 0
test_rows = 0
test_label_counts = Counter()

for chunk in pd.read_csv(input_file, chunksize=100_000, low_memory=False):
    if "Label" not in chunk.columns:
        raise ValueError("The input file does not contain a Label column.")

    labels = chunk["Label"].astype("string").str.strip()

    # Only BENIGN rows can go into the training file.
    is_benign = labels.eq("BENIGN")

    # Randomly choose about 80% of BENIGN rows for training.
    choose_for_training = (
        is_benign
        & (random_generator.random(len(chunk)) < 0.80)
    )

    training_data = chunk.loc[choose_for_training].drop(columns=["Label"])

    # Keep all attacks and the remaining BENIGN rows for testing.
    test_data = chunk.loc[~choose_for_training].copy()

    training_data.to_csv(
        train_file,
        index=False,
        mode="w" if first_train_chunk else "a",
        header=first_train_chunk,
    )

    test_data.to_csv(
        test_file,
        index=False,
        mode="w" if first_test_chunk else "a",
        header=first_test_chunk,
    )

    first_train_chunk = False
    first_test_chunk = False

    rows_seen += len(chunk)
    training_rows += len(training_data)
    test_rows += len(test_data)
    test_label_counts.update(
        test_data["Label"].astype("string").fillna("(missing label)").tolist()
    )

report = {
    "input_file": str(input_file),
    "rows_seen": rows_seen,
    "training_rows_benign_only": training_rows,
    "test_rows_with_labels": test_rows,
    "test_label_counts": dict(test_label_counts),
    "training_file": str(train_file),
    "test_file": str(test_file),
    "model_trained": False,
}

report_file.write_text(json.dumps(report, indent=2), encoding="utf-8")

print(f"Rows processed: {rows_seen:,}")
print(f"BENIGN training rows: {training_rows:,}")
print(f"Test rows: {test_rows:,}")
print(f"Training file: {train_file}")
print(f"Test file with labels: {test_file}")
print(f"Split report: {report_file}")
print("No model was trained.")