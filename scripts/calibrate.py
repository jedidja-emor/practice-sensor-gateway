"""Print the distribution statistics behind the triage thresholds.

Usage::

    python scripts/calibrate.py path/to/sensor_network_anomaly_dataset.csv

For each triage input it prints min / percentiles / max, then the share of
rows each spec rule would flag. These numbers are quoted in the README
("Dataset calibration") and in ``sensor_gateway/domain/thresholds.py``.
Standard library only, so it runs without the service dependencies.
"""

from __future__ import annotations

import argparse
import csv
import pathlib

COLUMNS = [
    "Packet_Drop_Rate",
    "Transmission_Delay_ms",
    "Residual_Energy",
    "CPU_Usage",
    "Signal_Strength",
    "Failed_Login_Attempts",
    "Suspicious_Packet_Count",
]

# (label, column, predicate) - mirrors the default thresholds.
RULES = [
    ("CRITICAL Packet_Drop_Rate > 0.40", "Packet_Drop_Rate", lambda v: v > 0.40),
    ("WARNING  Packet_Drop_Rate > 0.30", "Packet_Drop_Rate", lambda v: v > 0.30),
    ("CRITICAL Transmission_Delay_ms > 250", "Transmission_Delay_ms", lambda v: v > 250),
    ("WARNING  Transmission_Delay_ms > 120", "Transmission_Delay_ms", lambda v: v > 120),
    ("CRITICAL Residual_Energy < 15", "Residual_Energy", lambda v: v < 15),
    ("CRITICAL CPU_Usage >= 90", "CPU_Usage", lambda v: v >= 90),
    ("COMPROMISED Failed_Login_Attempts >= 5", "Failed_Login_Attempts", lambda v: v >= 5),
    ("COMPROMISED Unauthorized_Access_Flag", "Unauthorized_Access_Flag", lambda v: v == 1),
    ("SUSPICIOUS Suspicious_Packet_Count >= 10", "Suspicious_Packet_Count", lambda v: v >= 10),
]


def percentile(sorted_values: list[float], q: float) -> float:
    """Nearest-rank percentile (q in [0, 1]) of an already sorted list."""
    index = min(int(q * len(sorted_values)), len(sorted_values) - 1)
    return sorted_values[index]


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("raw_csv", type=pathlib.Path)
    args = parser.parse_args()

    with args.raw_csv.open(newline="", encoding="utf-8-sig") as handle:
        rows = list(csv.DictReader(handle))
    print(f"rows: {len(rows)}\n")

    print(f"{'column':<26}{'min':>9}{'p50':>9}{'p60':>9}{'p80':>9}{'p90':>9}{'max':>9}")
    for column in COLUMNS:
        values = sorted(float(row[column]) for row in rows)
        stats = [values[0], *(percentile(values, q) for q in (0.5, 0.6, 0.8, 0.9)), values[-1]]
        print(f"{column:<26}" + "".join(f"{s:>9.3f}" for s in stats))

    print("\nshare of rows flagged by each rule:")
    for label, column, predicate in RULES:
        share = sum(predicate(float(row[column])) for row in rows) / len(rows)
        print(f"  {label:<42}{share:>7.1%}")


if __name__ == "__main__":
    main()
