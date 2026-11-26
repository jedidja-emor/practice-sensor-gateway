"""Pydantic v2 contracts: the normalized telemetry record and API response models.

``TelemetryRecord`` is the single source of truth for what a *valid* row looks
like. Both ingestion paths (CSV upload and JSON array) feed raw dicts through
it, so normalization and bounds checks are identical regardless of transport.

Input keys use the Kaggle CSV column names (``Node_ID``, ``CPU_Usage`` ...).
``populate_by_name=True`` additionally accepts the snake_case attribute names,
which is convenient for JSON producers.

Bounds policy (see README "Dataset calibration"):
    * Bounds are *physical/logical* limits, not the observed dataset range,
      so legitimate but unusual readings are accepted and triaged instead of
      silently quarantined.
    * ``Packet_Drop_Rate`` is a fraction in [0, 1]; the Kaggle data spans
      0.01-0.50, so a percentage scale (0-100) would be wrong.
    * Triage-critical fields are required; descriptive metrics are optional so
      partially-populated JSON telemetry is still usable.
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from sensor_gateway.domain.ground_truth import GroundTruthReport
from sensor_gateway.domain.models import HealthStatus, SecurityStatus

#: Sensor categories present in the Kaggle dataset (all 7 observed values),
#: stored in the normalized UPPERCASE form. Unknown types are rejected rather
#: than passed through, so a typo cannot create a phantom sensor category.
SENSOR_TYPE_ALLOW_LIST: frozenset[str] = frozenset(
    {"GAS", "HUMIDITY", "LIGHT", "MOTION", "PRESSURE", "TEMPERATURE", "VIBRATION"}
)


class TelemetryRecord(BaseModel):
    """One validated, normalized telemetry event from a sensor node.

    Normalization rules:
        * ``node_id`` / ``sensor_type``: trimmed and UPPERCASED.
        * ``timestamp``: timezone-aware UTC. Naive timestamps (the Kaggle
          format ``2024-01-01 00:00:00``) are interpreted as UTC.
        * Blank strings are treated as missing values.
        * Booleans accept 0/1, true/false, yes/no (any case).
        * NaN / infinity are rejected for every numeric field.
    """

    model_config = ConfigDict(
        populate_by_name=True,
        extra="ignore",  # unknown columns are tolerated, not errors
        frozen=True,  # stored records must never be mutated in place
        str_strip_whitespace=True,
        allow_inf_nan=False,
    )

    # --- Identifiers & meta -------------------------------------------------
    node_id: str = Field(alias="Node_ID")
    timestamp: datetime = Field(alias="Timestamp")
    sensor_type: str = Field(alias="Sensor_Type")
    cluster_head_status: bool | None = Field(default=None, alias="Cluster_Head_Status")

    # --- Link & performance -------------------------------------------------
    packet_rate: float | None = Field(default=None, alias="Packet_Rate", ge=0)
    packet_drop_rate: float = Field(alias="Packet_Drop_Rate", ge=0.0, le=1.0)
    transmission_delay_ms: float = Field(alias="Transmission_Delay_ms", ge=0.0)
    signal_strength: float | None = Field(
        default=None, alias="Signal_Strength", ge=-120.0, le=0.0  # RSSI in dBm
    )
    hop_count: int | None = Field(default=None, alias="Hop_Count", ge=0)
    neighbor_count: int | None = Field(default=None, alias="Neighbor_Count", ge=0)
    retransmission_count: int | None = Field(default=None, alias="Retransmission_Count", ge=0)
    route_change_frequency: float | None = Field(default=None, alias="Route_Change_Frequency", ge=0)
    traffic_variance: float | None = Field(default=None, alias="Traffic_Variance", ge=0)
    mobility_index: float | None = Field(default=None, alias="Mobility_Index", ge=0)

    # --- Hardware health ----------------------------------------------------
    cpu_usage: float = Field(alias="CPU_Usage", ge=0.0, le=100.0)
    memory_usage: float | None = Field(default=None, alias="Memory_Usage", ge=0.0, le=100.0)
    residual_energy: float = Field(alias="Residual_Energy", ge=0.0)
    energy_consumption: float | None = Field(default=None, alias="Energy_Consumption", ge=0)
    temperature_value: float | None = Field(
        default=None, alias="Temperature_Value", ge=-40.0, le=125.0  # industrial range
    )
    humidity_value: float | None = Field(default=None, alias="Humidity_Value", ge=0.0, le=100.0)
    voltage_level: float | None = Field(default=None, alias="Voltage_Level", ge=0.0)

    # --- Security signals ---------------------------------------------------
    failed_login_attempts: int = Field(alias="Failed_Login_Attempts", ge=0)
    unauthorized_access_flag: bool = Field(alias="Unauthorized_Access_Flag")
    suspicious_packet_count: int = Field(alias="Suspicious_Packet_Count", ge=0)

    # --- Labels / analytical scores (optional: absent from the Kaggle CSV) --
    isolation_score: float | None = Field(default=None, alias="Isolation_Score")
    encoded_feature_score: float | None = Field(default=None, alias="Encoded_Feature_Score")
    anomaly_status: str | None = Field(default=None, alias="Anomaly_Status")

    @model_validator(mode="before")
    @classmethod
    def _blank_strings_to_none(cls, data: Any) -> Any:
        """Treat empty / whitespace-only CSV cells as missing values.

        Without this, ``""`` for an optional float would be a parse error
        instead of "not reported".
        """
        if isinstance(data, dict):
            return {
                key: (None if isinstance(value, str) and not value.strip() else value)
                for key, value in data.items()
            }
        return data

    @field_validator("node_id", mode="before")
    @classmethod
    def _normalize_node_id(cls, value: Any) -> str:
        """Trim + uppercase; reject empty IDs. Integers (JSON ``1001``) become strings."""
        if value is None or (isinstance(value, str) and not value.strip()):
            raise ValueError("Node_ID must not be empty")
        if isinstance(value, bool) or not isinstance(value, (str, int)):
            raise ValueError("Node_ID must be a string or integer")
        return str(value).strip().upper()

    @field_validator("sensor_type", mode="before")
    @classmethod
    def _normalize_sensor_type(cls, value: Any) -> Any:
        """Trim + uppercase, then enforce the allow-list."""
        if not isinstance(value, str):
            return value  # let Pydantic produce the standard type error
        normalized = value.strip().upper()
        if normalized not in SENSOR_TYPE_ALLOW_LIST:
            allowed = ", ".join(sorted(SENSOR_TYPE_ALLOW_LIST))
            raise ValueError(f"unknown Sensor_Type '{value.strip()}' (allowed: {allowed})")
        return normalized

    @field_validator("timestamp", mode="after")
    @classmethod
    def _to_utc(cls, value: datetime) -> datetime:
        """Make every timestamp timezone-aware UTC (naive input is assumed UTC)."""
        if value.tzinfo is None:
            return value.replace(tzinfo=UTC)
        return value.astimezone(UTC)

    @field_validator("anomaly_status", mode="after")
    @classmethod
    def _normalize_label(cls, value: str | None) -> str | None:
        """Keep the label's original wording but drop stray whitespace."""
        return value.strip() if value else None

    @property
    def event_key(self) -> tuple[str, datetime]:
        """Composite idempotency key ``(node_id, timestamp)``."""
        return (self.node_id, self.timestamp)


# ---------------------------------------------------------------------------
# API response models
# ---------------------------------------------------------------------------


class RejectedRow(BaseModel):
    """A quarantined input row and the reasons it failed validation."""

    row_number: int = Field(description="1-based data row (CSV header excluded) or JSON array index + 1")
    node_id: str | None = Field(description="Raw Node_ID if one was present, else null")
    errors: list[str]


class IngestReport(BaseModel):
    """Result of one ingestion batch. Invariant:
    ``total_rows == accepted_count + duplicate_count + rejected_count``.

    The breakdowns count the triage outcome of every *accepted* event in this
    batch (including delayed events that did not become the node's latest state).
    """

    total_rows: int
    accepted_count: int
    duplicate_count: int
    rejected_count: int
    operational_breakdown: dict[HealthStatus, int]
    security_breakdown: dict[SecurityStatus, int]
    rejected: list[RejectedRow]


class NodeSummary(BaseModel):
    """Latest known state of a node, as listed by ``GET /api/v1/nodes``."""

    node_id: str
    sensor_type: str
    timestamp: datetime
    cluster_head: bool | None
    health: HealthStatus
    security: SecurityStatus
    anomaly_status: str | None


class NodeDetail(NodeSummary):
    """Full latest state of one node, including metrics and operator guidance."""

    ingested_at: datetime = Field(description="When the gateway received this event (UTC)")
    health_reasons: list[str]
    security_reasons: list[str]
    recommendation: str
    metrics: dict[str, float | int | bool | None]


class QuarantinedRowOut(RejectedRow):
    """Quarantine audit entry: rejection plus the raw payload and receive time."""

    ingested_at: datetime
    raw: dict[str, Any]


class FleetSummary(BaseModel):
    """Aggregate fleet view over the latest state of every node."""

    total_nodes: int
    total_events: int = Field(description="Distinct accepted events stored (history included)")
    quarantined_rows: int
    health: dict[HealthStatus, int]
    security: dict[SecurityStatus, int]
    ground_truth: GroundTruthReport
