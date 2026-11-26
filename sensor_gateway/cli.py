"""Command-line ingestion runner (no HTTP server needed).

Usage::

    python -m sensor_gateway.cli data/sensor_sample_500.csv [more.csv ...] [--summary]

Files are ingested in order into one in-memory service, so duplicates and
out-of-order events are resolved across files exactly as the API would.
Prints each ``IngestReport`` as JSON; ``--summary`` also prints the fleet
summary including the ground-truth diagnostic. Exit code is 1 if any file
cannot be read as CSV (row-level rejections do not change the exit code).
"""

from __future__ import annotations

import argparse
import json
import pathlib
import sys

from sensor_gateway.ingestion import CsvFormatError, read_csv_rows
from sensor_gateway.services import GatewayService


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="sensor-gateway", description="Ingest telemetry CSV files.")
    parser.add_argument("files", nargs="+", type=pathlib.Path, help="CSV files to ingest in order")
    parser.add_argument("--summary", action="store_true", help="print the fleet summary at the end")
    parser.add_argument("--show-rejected", action="store_true", help="include rejected rows in output")
    args = parser.parse_args(argv)

    service = GatewayService()
    exit_code = 0
    for path in args.files:
        try:
            report = service.ingest(read_csv_rows(path.read_bytes()))
        except (OSError, CsvFormatError) as exc:
            print(f"{path}: {exc}", file=sys.stderr)
            exit_code = 1
            continue
        exclude = None if args.show_rejected else {"rejected"}
        print(json.dumps({"file": str(path), **report.model_dump(mode="json", exclude=exclude)}, indent=2))

    if args.summary:
        print(json.dumps({"fleet_summary": service.fleet_summary().model_dump(mode="json")}, indent=2))
    return exit_code


if __name__ == "__main__":
    raise SystemExit(main())
