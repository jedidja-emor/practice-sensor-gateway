"""Ingestion endpoints: CSV upload and JSON array.

Both return HTTP 200 with an ``IngestReport`` even when some rows are
rejected. Only a request that cannot be read at all (not UTF-8, no CSV
header, body not a JSON array) is answered with 4xx.
"""

from __future__ import annotations

from typing import Annotated, Any

from fastapi import APIRouter, Body, Depends, File, HTTPException, UploadFile, status

from sensor_gateway.api.dependencies import get_service
from sensor_gateway.ingestion import CsvFormatError, read_csv_rows
from sensor_gateway.schemas import IngestReport, QuarantinedRowOut
from sensor_gateway.services import GatewayService

router = APIRouter(prefix="/api/v1", tags=["ingestion"])

ServiceDep = Annotated[GatewayService, Depends(get_service)]


@router.post("/ingest/csv", response_model=IngestReport)
def ingest_csv(file: Annotated[UploadFile, File(description="Telemetry CSV")], service: ServiceDep) -> IngestReport:
    """Ingest a multipart CSV upload using the Kaggle column names.

    Declared as a sync ``def`` so FastAPI runs the CPU-bound parsing in a
    worker thread instead of blocking the event loop.
    """
    content = file.file.read()
    try:
        rows = read_csv_rows(content)
    except CsvFormatError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
    return service.ingest(rows)


@router.post("/ingest/json", response_model=IngestReport)
def ingest_json(
    records: Annotated[list[Any], Body(description="JSON array of raw telemetry objects")],
    service: ServiceDep,
) -> IngestReport:
    """Ingest a JSON array. ``row_number`` in the report is the array index + 1.

    Items are typed ``Any`` on purpose: a non-object element is quarantined
    as one rejected row instead of failing the whole request with 422.
    """
    return service.ingest(enumerate(records, start=1))


@router.get("/quarantine", response_model=list[QuarantinedRowOut], tags=["audit"])
def list_quarantine(service: ServiceDep) -> list[QuarantinedRowOut]:
    """Audit trail of every rejected row with its raw payload and receive time."""
    return service.list_quarantine()
