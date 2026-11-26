"""CSV parsing for telemetry uploads.

Only *file-level* problems (undecodable bytes, no header) raise; every
*row-level* problem is left to the validation step so a single bad row never
aborts the batch.

Row numbering: ``row_number`` 1 is the first data row after the header. This
matches what an operator sees when opening the file in a spreadsheet (minus
the header line).
"""

from __future__ import annotations

import csv
import io
from collections.abc import Iterator
from typing import Any


class CsvFormatError(ValueError):
    """The upload is not a readable CSV at all (as opposed to a bad row)."""


#: Key used to carry cells that appear beyond the header width.
EXTRA_CELLS_KEY = "__extra_cells__"


def read_csv_rows(content: bytes) -> Iterator[tuple[int, dict[str, Any]]]:
    """Yield ``(row_number, row_dict)`` for each data row in a CSV upload.

    * Decodes UTF-8 and strips an Excel byte-order mark if present.
    * Fully blank lines are skipped and do not consume a row number.
    * Rows with more cells than the header keep the overflow under
      ``EXTRA_CELLS_KEY`` so validation can reject them explicitly.

    The header is checked eagerly (before the first yield is requested) so a
    file-level error surfaces as soon as the caller starts iterating.

    Raises:
        CsvFormatError: if the bytes are not UTF-8 or there is no header row.
    """
    try:
        text = content.decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        raise CsvFormatError("file is not valid UTF-8 text") from exc

    reader = csv.DictReader(io.StringIO(text, newline=""), restkey=EXTRA_CELLS_KEY)
    if not reader.fieldnames:
        raise CsvFormatError("CSV has no header row")
    # Header cells are trimmed so " CPU_Usage" still maps to the right field.
    reader.fieldnames = [name.strip() for name in reader.fieldnames]

    def _rows() -> Iterator[tuple[int, dict[str, Any]]]:
        row_number = 0
        for row in reader:
            if not any((value or "").strip() for key, value in row.items() if key != EXTRA_CELLS_KEY):
                continue  # blank line
            row_number += 1
            yield row_number, row

    return _rows()
