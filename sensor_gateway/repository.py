"""State repository: idempotent event store + latest state per node.

Two guarantees:

1. **Idempotency** - an event is identified by ``(node_id, timestamp)``.
   Re-sending it (gateway retry, replayed batch) is reported as a duplicate
   and changes nothing; the first stored copy wins.

2. **Temporal resolution** - a node's *latest* state is only replaced when
   ``incoming.timestamp >= stored.timestamp``. A delayed packet is still
   stored as history, but it never clobbers newer telemetry.

``TelemetryRepository`` is a Protocol so the in-memory implementation can be
swapped for Postgres/TimescaleDB (events hypertable + latest-state table
updated with ``ON CONFLICT ... WHERE excluded.ts >= nodes.ts``) or Redis
(``SET key NX EX <ttl>`` for the idempotency check) without touching the
service or API layers.
"""

from __future__ import annotations

import threading
from dataclasses import dataclass
from datetime import datetime
from enum import Enum
from typing import Any, Protocol

from sensor_gateway.domain.models import TriageResult
from sensor_gateway.schemas import RejectedRow, TelemetryRecord


@dataclass(frozen=True, slots=True)
class StoredEvent:
    """A triaged telemetry event as persisted by the gateway."""

    record: TelemetryRecord
    triage: TriageResult
    ingested_at: datetime  # gateway receive time (UTC); starts Cbw "awareness" clock


@dataclass(frozen=True, slots=True)
class QuarantinedRow:
    """Audit-trail entry for a rejected input row (kept, never silently dropped)."""

    rejected: RejectedRow
    raw: dict[str, Any]
    ingested_at: datetime


class AddOutcome(Enum):
    """What ``TelemetryRepository.add`` did with an event."""

    LATEST = "latest"  # new event, now the node's latest state
    HISTORICAL = "historical"  # new but older than stored latest state (out-of-order)
    DUPLICATE = "duplicate"  # (node_id, timestamp) already stored; ignored


class TelemetryRepository(Protocol):
    """Storage port used by the service layer."""

    def add(self, event: StoredEvent) -> AddOutcome: ...
    def get_latest(self, node_id: str) -> StoredEvent | None: ...
    def list_latest(self) -> list[StoredEvent]: ...
    def event_count(self) -> int: ...
    def quarantine(self, row: QuarantinedRow) -> None: ...
    def list_quarantine(self) -> list[QuarantinedRow]: ...


class InMemoryTelemetryRepository:
    """Thread-safe in-memory implementation (single process, non-durable).

    Suitable for the assignment and tests. A lock makes each ``add`` atomic,
    so concurrent requests cannot both "win" the dedup check.
    """

    def __init__(self) -> None:
        self._events: dict[tuple[str, datetime], StoredEvent] = {}
        self._latest: dict[str, StoredEvent] = {}
        self._quarantine: list[QuarantinedRow] = []
        self._lock = threading.Lock()

    def add(self, event: StoredEvent) -> AddOutcome:
        """Store an event; see module docstring for the dedup/ordering rules."""
        key = event.record.event_key
        with self._lock:
            if key in self._events:
                return AddOutcome.DUPLICATE
            self._events[key] = event

            current = self._latest.get(event.record.node_id)
            if current is None or event.record.timestamp >= current.record.timestamp:
                self._latest[event.record.node_id] = event
                return AddOutcome.LATEST
            return AddOutcome.HISTORICAL

    def get_latest(self, node_id: str) -> StoredEvent | None:
        """Latest state for an already-normalized (UPPERCASE) node id."""
        with self._lock:
            return self._latest.get(node_id)

    def list_latest(self) -> list[StoredEvent]:
        """Latest state of every node, sorted by node_id (lexicographic)."""
        with self._lock:
            return [self._latest[node_id] for node_id in sorted(self._latest)]

    def event_count(self) -> int:
        """Number of distinct events stored (history included)."""
        with self._lock:
            return len(self._events)

    def quarantine(self, row: QuarantinedRow) -> None:
        """Append a rejected row to the audit trail."""
        with self._lock:
            self._quarantine.append(row)

    def list_quarantine(self) -> list[QuarantinedRow]:
        """All quarantined rows in arrival order."""
        with self._lock:
            return list(self._quarantine)
