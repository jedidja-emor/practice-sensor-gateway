"""Domain value types shared by the triage rules and the rest of the service."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import StrEnum
from typing import Protocol


class HealthStatus(StrEnum):
    """Operational health axis: infrastructure condition of the node."""

    HEALTHY = "HEALTHY"
    WARNING = "WARNING"
    CRITICAL = "CRITICAL"


class SecurityStatus(StrEnum):
    """Security alert axis: evaluated independently of operational health."""

    CLEAR = "CLEAR"
    SUSPICIOUS = "SUSPICIOUS"
    COMPROMISED = "COMPROMISED"


class TelemetryLike(Protocol):
    """Minimal read-only view of a telemetry event that the rules need.

    Declared as a Protocol so the domain does not depend on the Pydantic
    schema; any object with these attributes (a Pydantic model, a dataclass,
    a test stub) can be triaged.
    """

    @property
    def packet_drop_rate(self) -> float: ...
    @property
    def residual_energy(self) -> float: ...
    @property
    def cpu_usage(self) -> float: ...
    @property
    def transmission_delay_ms(self) -> float: ...
    @property
    def failed_login_attempts(self) -> int: ...
    @property
    def unauthorized_access_flag(self) -> bool: ...
    @property
    def suspicious_packet_count(self) -> int: ...


@dataclass(frozen=True, slots=True)
class TriageResult:
    """Outcome of both triage axes plus the human-readable rule hits.

    The ``*_reasons`` lists make every status explainable to an operator,
    which matters when a COMPROMISED verdict may start a Cbw/NIS2 24-hour
    incident-reporting clock.
    """

    health: HealthStatus
    security: SecurityStatus
    health_reasons: tuple[str, ...] = field(default_factory=tuple)
    security_reasons: tuple[str, ...] = field(default_factory=tuple)

    @property
    def is_flagged(self) -> bool:
        """True if either axis is outside its nominal state."""
        return self.health is not HealthStatus.HEALTHY or self.security is not SecurityStatus.CLEAR
