"""Build ``data/sensor_sample_500.csv`` from the raw Kaggle CSV.

Usage::

    python scripts/build_fixture.py path/to/sensor_network_anomaly_dataset.csv

Takes the first N data rows (default 500) and puts 5 hand-crafted dirty rows
at the top of the file. Each one targets one defensive behaviour:

    row 1  Duplicate     exact copy of the first data row (node 1001). The
                         original row further down becomes the duplicate.
    row 2  Out-of-order  node 1001 with an OLDER timestamp, placed after the
                         newer 1001 record in row 1. Distinctive CPU_Usage=99
                         so tests can prove it did not become latest state.
    row 3  Casing/trim   Node_ID "  node_104 " and Sensor_Type "vibration";
                         must normalize to NODE_104 / VIBRATION.
    row 4  Bad metrics   CPU_Usage=142.5 and Packet_Drop_Rate=-0.4; rejected.
    row 5  Corrupt meta  blank Node_ID and malformed Timestamp; rejected.

Expected ingest of the fixture (505 rows): 502 accepted, 1 duplicate,
2 rejected; 501 distinct nodes.
"""

from __future__ import annotations

import argparse
import csv
import pathlib

DEFAULT_OUT = pathlib.Path(__file__).resolve().parents[1] / "data" / "sensor_sample_500.csv"


def build_dirty_rows(first: dict[str, str], template: dict[str, str]) -> list[dict[str, str]]:
    """Return the 5 edge-case rows derived from real dataset rows."""
    duplicate = dict(first)

    out_of_order = dict(first, Timestamp="2023-12-31 23:55:00", CPU_Usage="99.0")

    casing = dict(
        template, Node_ID="  node_104 ", Sensor_Type="vibration", Timestamp="2024-01-01 08:20:00"
    )

    bad_metrics = dict(
        template, Node_ID="9004", Timestamp="2024-01-01 08:21:00", CPU_Usage="142.5",
        Packet_Drop_Rate="-0.4",
    )

    corrupt_meta = dict(template, Node_ID="", Timestamp="not-a-timestamp")

    return [duplicate, out_of_order, casing, bad_metrics, corrupt_meta]


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("raw_csv", type=pathlib.Path, help="Kaggle sensor_network_anomaly_dataset.csv")
    parser.add_argument("--out", type=pathlib.Path, default=DEFAULT_OUT)
    parser.add_argument("--rows", type=int, default=500)
    args = parser.parse_args()

    with args.raw_csv.open(newline="", encoding="utf-8-sig") as handle:
        reader = csv.DictReader(handle)
        header = list(reader.fieldnames or [])
        rows = [row for _, row in zip(range(args.rows), reader)]

    dirty = build_dirty_rows(first=rows[0], template=rows[3])

    args.out.parent.mkdir(parents=True, exist_ok=True)
    with args.out.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=header, lineterminator="\n")
        writer.writeheader()
        writer.writerows(dirty + rows)
    print(f"wrote {len(dirty) + len(rows)} rows to {args.out}")


if __name__ == "__main__":
    main()
