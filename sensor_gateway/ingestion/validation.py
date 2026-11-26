"""Row-level validation shared by the CSV and JSON ingestion paths.

``validate_row`` never raises for bad data: it returns either an accepted
``TelemetryRecord`` or a ``RejectedRow`` carrying readable error messages.
This is what lets the API answer HTTP 200 with a partial-batch report instead
of failing the whole upload with 422.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from pydantic import ValidationError

from sensor_gateway.ingestion.csv_reader import EXTRA_CELLS_KEY
from sensor_gateway.schemas import RejectedRow, TelemetryRecord


@dataclass(frozen=True, slots=True)
class RowResult:
    """Outcome for one input row: exactly one of ``record`` / ``rejected`` is set."""

    row_number: int
    raw: dict[str, Any]
    record: TelemetryRecord | None = None
    rejected: RejectedRow | None = None


def _raw_node_id(raw: dict[str, Any]) -> str | None:
    """Best-effort Node_ID for the rejection report (null if blank/missing)."""
    value = raw.get("Node_ID", raw.get("node_id"))
    if value is None:
        return None
    text = str(value).strip()
    return text or None


def _format_errors(exc: ValidationError) -> list[str]:
    """Flatten Pydantic errors to ``"Field: message"`` strings.

    ``loc`` uses the input alias (e.g. ``CPU_Usage``) so messages refer to the
    column names the producer actually sent.
    """
    messages = []
    for error in exc.errors(include_url=False):
        field = ".".join(str(part) for part in error["loc"]) or "row"
        message = error["msg"].removeprefix("Value error, ")
        messages.append(f"{field}: {message}")
    return messages


def validate_row(row_number: int, raw: Any) -> RowResult:
    """Validate and normalize a single raw row.

    Args:
        row_number: 1-based position of the row in its batch.
        raw: the row as read from CSV (``dict[str, str]``) or JSON (any value).

    Returns:
        A ``RowResult`` with either the normalized record or the rejection.
    """
    if not isinstance(raw, dict):
        rejected = RejectedRow(
            row_number=row_number,
            node_id=None,
            errors=[f"row: expected a JSON object, got {type(raw).__name__}"],
        )
        return RowResult(row_number=row_number, raw={"value": raw}, rejected=rejected)

    if raw.get(EXTRA_CELLS_KEY):
        rejected = RejectedRow(
            row_number=row_number,
            node_id=_raw_node_id(raw),
            errors=["row: more cells than header columns"],
        )
        return RowResult(row_number=row_number, raw=raw, rejected=rejected)

    try:
        record = TelemetryRecord.model_validate(raw)
    except ValidationError as exc:
        rejected = RejectedRow(
            row_number=row_number, node_id=_raw_node_id(raw), errors=_format_errors(exc)
        )
        return RowResult(row_number=row_number, raw=raw, rejected=rejected)

    return RowResult(row_number=row_number, raw=raw, record=record)
