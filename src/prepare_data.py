from pathlib import Path
from collections import Counter
import json

import pandas as pd

project = Path(__file__).resolve().parents[1]
input_file = project / "data" / "processed" / "network_flows_selected.csv"
report_file = project / "data" / "processed" / "model_preparation_report.json"

total_rows = 0
feature_columns = None
label_counts = Counter()
missing_counts = Counter()
non_numeric_columns = set()

# Read the large CSV in smaller chunks.
for chunk in pd.read_csv(input_file, chunksize=100_000, low_memory=False):
    if "Label" not in chunk.columns:
        raise ValueError("The CSV does not contain a Label column.")

    # y is the answer/label column.
    y = chunk["Label"].astype("string").str.strip()

    # X is the network data, without the Label column.
    X = chunk.drop(columns=["Label"])

    if feature_columns is None:
        feature_columns = list(X.columns)

    total_rows += len(chunk)
    label_counts.update(y.fillna("(missing label)").tolist())

    # Check that feature columns are numeric and count missing values.
    for column in X.columns:
        if not pd.api.types.is_numeric_dtype(X[column]):
            non_numeric_columns.add(column)

        missing = int(X[column].isna().sum())
        if missing > 0:
            missing_counts[column] += missing

report = {
    "input_file": str(input_file),
    "rows": total_rows,
    "feature_count": len(feature_columns or []),
    "feature_columns": feature_columns or [],
    "label_column": "Label",
    "label_counts": dict(label_counts),
    "missing_feature_values": dict(missing_counts),
    "non_numeric_feature_columns": sorted(non_numeric_columns),
    "model_trained": False,
}

report_file.write_text(json.dumps(report, indent=2), encoding="utf-8")

print(f"Rows checked: {total_rows:,}")
print(f"Feature columns: {len(feature_columns or [])}")
print(f"Label categories: {len(label_counts)}")
print(f"Missing feature values: {dict(missing_counts) if missing_counts else 'None'}")
print(f"Non-numeric feature columns: {sorted(non_numeric_columns) if non_numeric_columns else 'None'}")
print(f"Report saved to: {report_file}")
print("No model was trained.")