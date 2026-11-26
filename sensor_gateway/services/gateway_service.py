"""Application service: orchestrates validation, triage, storage and queries.

The service is transport-agnostic. FastAPI routes and the CLI both call it
with an iterable of ``(row_number, raw_row)`` pairs, so behaviour is the same
no matter how data arrives.
"""

from __future__ import annotations

from collections import Counter
from collections.abc import Callable, Iterable
from datetime import UTC, datetime
from typing import Any

from sensor_gateway.domain.ground_truth import compare_with_ground_truth
from sensor_gateway.domain.models import HealthStatus, SecurityStatus
from sensor_gateway.domain.recommendations import build_recommendation
from sensor_gateway.domain.thresholds import DEFAULT_THRESHOLDS, TriageThresholds
from sensor_gateway.domain.triage import triage
from sensor_gateway.ingestion.validation import validate_row
from sensor_gateway.repository import (
    AddOutcome,
    InMemoryTelemetryRepository,
    QuarantinedRow,
    StoredEvent,
    TelemetryRepository,
)
from sensor_gateway.schemas import (
    FleetSummary,
    IngestReport,
    NodeDetail,
    NodeSummary,
    QuarantinedRowOut,
    RejectedRow,
)

#: Fields copied into ``NodeDetail.metrics`` (identifiers/labels are top-level).
_NON_METRIC_FIELDS = {"node_id", "timestamp", "sensor_type", "cluster_head_status", "anomaly_status"}


def _utc_now() -> datetime:
    return datetime.now(UTC)


def normalize_node_id(node_id: str) -> str:
    """Normalize a path/query node id the same way ingestion does."""
    return node_id.strip().upper()


class GatewayService:
    """Use cases of the triage gateway.

    Args:
        repository: storage port; defaults to a fresh in-memory store.
        thresholds: triage limits; defaults to ``DEFAULT_THRESHOLDS``.
        clock: injectable "now" for deterministic ``ingested_at`` in tests.
    """

    def __init__(
        self,
        repository: TelemetryRepository | None = None,
        thresholds: TriageThresholds = DEFAULT_THRESHOLDS,
        clock: Callable[[], datetime] = _utc_now,
    ) -> None:
        self._repo: TelemetryRepository = repository or InMemoryTelemetryRepository()
        self._thresholds = thresholds
        self._clock = clock

    # ------------------------------------------------------------------ ingest

    def ingest(self, rows: Iterable[tuple[int, Any]]) -> IngestReport:
        """Validate, triage and store a batch, never failing on bad rows.

        Every row ends in exactly one bucket - accepted, duplicate or
        rejected - so ``total == accepted + duplicate + rejected``.
        Breakdowns count the triage outcome of each accepted event in this
        batch, including out-of-order events stored only as history.
        """
        received_at = self._clock()
        total = accepted = duplicates = 0
        rejected: list[RejectedRow] = []
        health_counts: Counter[HealthStatus] = Counter()
        security_counts: Counter[SecurityStatus] = Counter()

        for row_number, raw in rows:
            total += 1
            result = validate_row(row_number, raw)

            if result.rejected is not None:
                rejected.append(result.rejected)
                self._repo.quarantine(
                    QuarantinedRow(rejected=result.rejected, raw=result.raw, ingested_at=received_at)
                )
                continue

            outcome = triage(result.record, self._thresholds)
            stored = StoredEvent(record=result.record, triage=outcome, ingested_at=received_at)
            if self._repo.add(stored) is AddOutcome.DUPLICATE:
                duplicates += 1
                continue

            accepted += 1
            health_counts[outcome.health] += 1
            security_counts[outcome.security] += 1

        return IngestReport(
            total_rows=total,
            accepted_count=accepted,
            duplicate_count=duplicates,
            rejected_count=len(rejected),
            operational_breakdown={status: health_counts[status] for status in HealthStatus},
            security_breakdown={status: security_counts[status] for status in SecurityStatus},
            rejected=rejected,
        )

    # ----------------------------------------------------------------- queries

    def list_nodes(
        self,
        health: HealthStatus | None = None,
        security: SecurityStatus | None = None,
        cluster_head: bool | None = None,
    ) -> list[NodeSummary]:
        """Latest state per node, sorted by node_id, with optional AND-ed filters.

        ``cluster_head`` matches only nodes that reported the flag; nodes with
        an unknown cluster-head status are excluded when the filter is set.
        """
        nodes = []
        for event in self._repo.list_latest():
            if health is not None and event.triage.health is not health:
                continue
            if security is not None and event.triage.security is not security:
                continue
            if cluster_head is not None and event.record.cluster_head_status is not cluster_head:
                continue
            nodes.append(self._to_summary(event))
        return nodes

    def get_node(self, node_id: str) -> NodeDetail | None:
        """Case/whitespace-insensitive lookup of a node's latest state."""
        event = self._repo.get_latest(normalize_node_id(node_id))
        return self._to_detail(event) if event else None

    def fleet_summary(self) -> FleetSummary:
        """Aggregate counts over latest node states plus ground-truth alignment."""
        latest = self._repo.list_latest()
        health = Counter(event.triage.health for event in latest)
        security = Counter(event.triage.security for event in latest)
        ground_truth = compare_with_ground_truth(
            (event.record.anomaly_status, event.record.isolation_score, event.triage)
            for event in latest
        )
        return FleetSummary(
            total_nodes=len(latest),
            total_events=self._repo.event_count(),
            quarantined_rows=len(self._repo.list_quarantine()),
            health={status: health[status] for status in HealthStatus},
            security={status: security[status] for status in SecurityStatus},
            ground_truth=ground_truth,
        )

    def list_quarantine(self) -> list[QuarantinedRowOut]:
        """Rejected rows with raw payload, for audit (Cbw duty of care)."""
        return [
            QuarantinedRowOut(
                **row.rejected.model_dump(), ingested_at=row.ingested_at, raw=row.raw
            )
            for row in self._repo.list_quarantine()
        ]

    # ---------------------------------------------------------------- mapping

    @staticmethod
    def _to_summary(event: StoredEvent) -> NodeSummary:
        record = event.record
        return NodeSummary(
            node_id=record.node_id,
            sensor_type=record.sensor_type,
            timestamp=record.timestamp,
            cluster_head=record.cluster_head_status,
            health=event.triage.health,
            security=event.triage.security,
            anomaly_status=record.anomaly_status,
        )

    @classmethod
    def _to_detail(cls, event: StoredEvent) -> NodeDetail:
        summary = cls._to_summary(event)
        metrics = event.record.model_dump(exclude=_NON_METRIC_FIELDS)
        return NodeDetail(
            **summary.model_dump(),
            ingested_at=event.ingested_at,
            health_reasons=list(event.triage.health_reasons),
            security_reasons=list(event.triage.security_reasons),
            recommendation=build_recommendation(event.triage),
            metrics=metrics,
        )
