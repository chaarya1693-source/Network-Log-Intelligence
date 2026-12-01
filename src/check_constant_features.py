from pathlib import Path
import pandas as pd

project = Path(__file__).resolve().parents[1]
file = project / "data" / "processed" / "network_flows_ready.csv"

minimum = {}
maximum = {}

# Read 100,000 rows at a time and track each feature's smallest and largest value.
for chunk in pd.read_csv(file, chunksize=100_000, low_memory=False):
    for column in chunk.columns:
        if column == "Label":
            continue

        values = pd.to_numeric(chunk[column], errors="coerce")
        chunk_min = values.min()
        chunk_max = values.max()

        minimum[column] = min(minimum.get(column, chunk_min), chunk_min)
        maximum[column] = max(maximum.get(column, chunk_max), chunk_max)

constant = [column for column in minimum if minimum[column] == maximum[column]]

print("Features with the same value in every row:")
print(constant if constant else "None found")