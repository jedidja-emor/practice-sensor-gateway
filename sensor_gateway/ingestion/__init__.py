"""Input adapters: turn CSV bytes / JSON arrays into validated records.

Both transports end in ``validation.validate_row`` so the rules are identical.
"""

from sensor_gateway.ingestion.csv_reader import CsvFormatError, read_csv_rows
from sensor_gateway.ingestion.validation import RowResult, validate_row

__all__ = ["CsvFormatError", "RowResult", "read_csv_rows", "validate_row"]
