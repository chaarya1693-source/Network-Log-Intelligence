from pathlib import Path
import pandas as pd

project = Path(__file__).resolve().parents[1]
source = project / "data" / "processed" / "network_flows_clean_v2.csv"
output = project / "data" / "processed" / "network_flows_ready.csv"

columns_to_fill = ["Flow Bytes/s", "Flow Packets/s"]

# Find the middle value in each column, using only these two columns.
medians = pd.read_csv(source, usecols=columns_to_fill).median()
print("Missing values will be filled with:", medians.to_dict())

# Copy the data in chunks so the whole large file isn't loaded at once.
first_chunk = True
for chunk in pd.read_csv(source, chunksize=100_000, low_memory=False):
    for column in columns_to_fill:
        chunk[column] = pd.to_numeric(chunk[column], errors="coerce")
        chunk[column] = chunk[column].fillna(medians[column])

    chunk.to_csv(
        output,
        index=False,
        mode="w" if first_chunk else "a",
        header=first_chunk,
    )
    first_chunk = False

print(f"Finished. New file saved to: {output}")