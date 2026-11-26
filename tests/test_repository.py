"""Unit tests for idempotent storage and out-of-order resolution."""

from __future__ import annotations

from datetime import UTC, datetime

from sensor_gateway.domain import triage
from sensor_gateway.ingestion import validate_row
from sensor_gateway.repository import AddOutcome, InMemoryTelemetryRepository, StoredEvent
from tests.conftest import make_row

NOW = datetime(2026, 11, 26, tzinfo=UTC)


def event(**overrides) -> StoredEvent:
    record = validate_row(1, make_row(**overrides)).record
    return StoredEvent(record=record, triage=triage(record), ingested_at=NOW)


def test_first_event_becomes_latest() -> None:
    repo = InMemoryTelemetryRepository()
    assert repo.add(event()) is AddOutcome.LATEST
    assert repo.get_latest("2001") is not None


def test_exact_duplicate_is_ignored_and_first_copy_wins() -> None:
    repo = InMemoryTelemetryRepository()
    repo.add(event(CPU_Usage=10))
    assert repo.add(event(CPU_Usage=99)) is AddOutcome.DUPLICATE
    assert repo.event_count() == 1
    assert repo.get_latest("2001").record.cpu_usage == 10


def test_duplicate_key_is_compared_after_normalization() -> None:
    repo = InMemoryTelemetryRepository()
    repo.add(event(Node_ID="2001", Timestamp="2024-01-01 00:00:00"))
    same = event(Node_ID=" 2001 ", Timestamp="2024-01-01T07:00:00+07:00")
    assert repo.add(same) is AddOutcome.DUPLICATE


def test_out_of_order_event_does_not_clobber_newer_state() -> None:
    repo = InMemoryTelemetryRepository()
    repo.add(event(Timestamp="2024-01-01 12:00:00", CPU_Usage=20))
    delayed = event(Timestamp="2024-01-01 11:00:00", CPU_Usage=95)
    assert repo.add(delayed) is AddOutcome.HISTORICAL
    assert repo.get_latest("2001").record.cpu_usage == 20
    assert repo.event_count() == 2  # history is kept


def test_newer_event_replaces_latest() -> None:
    repo = InMemoryTelemetryRepository()
    repo.add(event(Timestamp="2024-01-01 11:00:00"))
    assert repo.add(event(Timestamp="2024-01-01 12:00:00", CPU_Usage=55)) is AddOutcome.LATEST
    assert repo.get_latest("2001").record.cpu_usage == 55


def test_list_latest_is_sorted_by_node_id() -> None:
    repo = InMemoryTelemetryRepository()
    for node in ["C", "A", "B"]:
        repo.add(event(Node_ID=node))
    assert [e.record.node_id for e in repo.list_latest()] == ["A", "B", "C"]
