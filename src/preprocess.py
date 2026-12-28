"""Inspect and clean CICIDS2017 flow CSV files stored in a ZIP archive.

This script does not train a model. It preserves labels for later evaluation,
keeps numeric flow features, and writes separate processed CSV and JSON files.
"""
from __future__ import annotations

import argparse
import json
import zipfile
from collections import Counter
from pathlib import Path

import numpy as np
import pandas as pd

PROJECT_ROOT = Path(__file__).resolve().parents[1]
DEFAULT_ARCHIVE = PROJECT_ROOT / "data" / "raw" / "archive (3).zip"
DEFAULT_OUTPUT = PROJECT_ROOT / "data" / "processed" / "network_flows_clean.csv"


def clean_name(name: str) -> str:
    """Remove whitespace around the dataset's column names."""
    return name.strip()


def main() -> None:
    parser = argparse.ArgumentParser(description="Clean CICIDS2017 CSVs from a ZIP archive.")
    parser.add_argument("--input", type=Path, default=DEFAULT_ARCHIVE, help="Path to the original ZIP file")
    parser.add_argument("--output", type=Path, default=DEFAULT_OUTPUT, help="Path for the cleaned CSV")
    parser.add_argument("--chunksize", type=int, default=100_000, help="Rows read at a time")
    args = parser.parse_args()

    if not args.input.is_file():
        raise FileNotFoundError(f"ZIP file not found: {args.input}\nCopy it into data/raw/ or pass --input.")
    if args.chunksize < 1:
        raise ValueError("--chunksize must be greater than zero")

    args.output.parent.mkdir(parents=True, exist_ok=True)
    # Each run starts a fresh output so old and new results cannot be mixed.
    if args.output.exists():
        args.output.unlink()

    total_rows = 0
    file_summaries = []
    labels: Counter[str] = Counter()
    missing_values: Counter[str] = Counter()
    output_header_written = False

    with zipfile.ZipFile(args.input) as archive:
        csv_members = [item for item in archive.infolist() if item.filename.lower().endswith(".csv")]
        if not csv_members:
            raise ValueError("The ZIP archive does not contain any CSV files.")

        for member in csv_members:
            file_rows = 0
            file_labels: Counter[str] = Counter()
            with archive.open(member) as stream:
                # CICIDS2017 headers can include a UTF-8 BOM and leading spaces.
                chunks = pd.read_csv(stream, encoding="utf-8-sig", chunksize=args.chunksize, low_memory=False)
                for chunk in chunks:
                    chunk.columns = [clean_name(str(name)) for name in chunk.columns]

                    if "Label" not in chunk.columns:
                        raise ValueError(f"No Label column found in {member.filename}")

                    # There are two columns named 'Fwd Header Length' after trimming.
                    # Keep the first copy so the output has unique column names.
                    chunk = chunk.drop(columns=["Fwd Header Length.1"], errors="ignore")
                    chunk = chunk.loc[:, ~chunk.columns.duplicated(keep="first")].copy()
                    label = chunk.pop("Label").astype("string").str.strip()
                    label = label.fillna("")

                    for column in chunk.columns:
                        chunk[column] = pd.to_numeric(chunk[column], errors="coerce")
                    chunk = chunk.replace([np.inf, -np.inf], np.nan)

                    # Discard only rows with no usable numeric flow values at all.
                    has_any_feature = chunk.notna().any(axis=1)
                    chunk = chunk.loc[has_any_feature].copy()
                    label = label.loc[has_any_feature]
                    chunk.insert(len(chunk.columns), "Label", label)

                    file_rows += len(chunk)
                    total_rows += len(chunk)
                    labels.update(label.tolist())
                    file_labels.update(label.tolist())
                    for column, count in chunk.isna().sum().items():
                        missing_values[column] += int(count)

                    chunk.to_csv(args.output, mode="a", index=False, header=not output_header_written)
                    output_header_written = True

            file_summaries.append({"file": member.filename, "cleaned_rows": file_rows, "labels": dict(file_labels)})
            print(f"Processed {member.filename}: {file_rows:,} rows")

    report_path = args.output.with_name("preprocessing_report.json")
    report = {
        "input_zip": str(args.input.resolve()),
        "output_csv": str(args.output.resolve()),
        "csv_files": len(file_summaries),
        "cleaned_rows": total_rows,
        "columns": "numeric flow features plus Label; duplicate trimmed column names removed",
        "label_counts": dict(labels),
        "missing_value_counts": dict(missing_values),
        "files": file_summaries,
        "notes": [
            "Original ZIP was read without modification.",
            "Labels are preserved for later evaluation and are not numeric model features.",
            "Infinite and nonnumeric feature values become blank (NaN) cells.",
            "Partial missing values are reported and retained for an explicit later imputation decision.",
            "This step does not train an anomaly detection model.",
        ],
    }
    report_path.write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(f"\nDone. Cleaned rows: {total_rows:,}")
    print(f"Cleaned CSV: {args.output}")
    print(f"Report: {report_path}")
    print("Review missing values before model training; no model was trained.")


if __name__ == "__main__":
    main()
