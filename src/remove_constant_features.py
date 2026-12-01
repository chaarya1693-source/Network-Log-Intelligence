from pathlib import Path
import pandas as pd

project = Path(__file__).resolve().parents[1]
source = project / "data" / "processed" / "network_flows_ready.csv"
output = project / "data" / "processed" / "network_flows_selected.csv"

constant_columns = [
    "Bwd PSH Flags",
    "Bwd URG Flags",
    "Fwd Avg Bytes/Bulk",
    "Fwd Avg Packets/Bulk",
    "Fwd Avg Bulk Rate",
    "Bwd Avg Bytes/Bulk",
    "Bwd Avg Packets/Bulk",
    "Bwd Avg Bulk Rate",
]

first_chunk = True

for chunk in pd.read_csv(source, chunksize=100_000, low_memory=False):
    chunk = chunk.drop(columns=constant_columns, errors="ignore")
    chunk.to_csv(
        output,
        index=False,
        mode="w" if first_chunk else "a",
        header=first_chunk,
    )
    first_chunk = False

print(f"Finished. New file saved to: {output}")