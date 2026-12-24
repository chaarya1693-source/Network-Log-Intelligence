"""
lab/mark_attack.py -- Record start/stop timestamps of authorized lab test runs
in lab/anomaly_log.csv (columns: start,end,device,type).

These labels are strictly for EVALUATION (ml/evaluate_live.py), NEVER training.

Usage:
    python -m lab.mark_attack start connection_burst NET:aa:bb:cc:dd:ee:01
    python -m lab.mark_attack stop
"""
from __future__ import annotations

import argparse
import csv
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

LAB_DIR = Path(__file__).resolve().parent
ACTIVE_MARKER = LAB_DIR / '.active_attack.json'
DEFAULT_LOG = LAB_DIR / 'anomaly_log.csv'
CSV_FIELDS = ['start', 'end', 'device', 'type']


def start_mark(
    attack_type: str,
    device: str,
    marker_path: Optional[Path] = None,
    now: Optional[datetime] = None,
) -> dict:
    """Start marking an authorized lab test interval."""
    marker = marker_path or ACTIVE_MARKER
    if marker.exists():
        raise RuntimeError(
            f"An active mark already exists at {marker}. Run 'stop' before starting a new one."
        )
    ts = (now or datetime.now(timezone.utc)).astimezone(timezone.utc)
    data = {
        'start': ts.isoformat(),
        'device': device.strip(),
        'type': attack_type.strip(),
    }
    marker.parent.mkdir(parents=True, exist_ok=True)
    marker.write_text(json.dumps(data, indent=2), encoding='utf-8')
    return data


def stop_mark(
    marker_path: Optional[Path] = None,
    log_path: Optional[Path] = None,
    now: Optional[datetime] = None,
) -> dict:
    """Stop the active mark and append (start, end, device, type) to anomaly_log.csv."""
    marker = marker_path or ACTIVE_MARKER
    log_csv = log_path or DEFAULT_LOG
    if not marker.exists():
        raise RuntimeError(f"No active mark found at {marker}. Run 'start' first.")
    active = json.loads(marker.read_text(encoding='utf-8'))
    ts_end = (now or datetime.now(timezone.utc)).astimezone(timezone.utc)
    row = {
        'start': active['start'],
        'end': ts_end.isoformat(),
        'device': active['device'],
        'type': active['type'],
    }
    log_csv.parent.mkdir(parents=True, exist_ok=True)
    write_header = not log_csv.exists() or log_csv.stat().st_size == 0
    with open(log_csv, 'a', encoding='utf-8', newline='') as f:
        writer = csv.DictWriter(f, fieldnames=CSV_FIELDS)
        if write_header:
            writer.writeheader()
        writer.writerow(row)
    marker.unlink()
    return row


def main() -> None:
    parser = argparse.ArgumentParser(description='Mark start/stop of lab evaluation intervals')
    sub = parser.add_subparsers(dest='cmd', required=True)

    p_start = sub.add_parser('start', help='Start marking a lab test scenario')
    p_start.add_argument('type', help='Scenario label (e.g. connection_burst, many_destinations)')
    p_start.add_argument('device', help='Device ID (e.g. NET:aa:bb:cc:dd:ee:01 or all)')

    sub.add_parser('stop', help='Stop the active mark and append to lab/anomaly_log.csv')

    args = parser.parse_args()
    if args.cmd == 'start':
        res = start_mark(args.type, args.device)
        print(f"Started mark: type={res['type']} device={res['device']} start={res['start']}")
    else:
        res = stop_mark()
        print(
            f"Recorded mark in {DEFAULT_LOG}: "
            f"type={res['type']} device={res['device']} {res['start']} -> {res['end']}"
        )


if __name__ == '__main__':
    main()
