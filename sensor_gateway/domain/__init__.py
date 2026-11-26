"""Pure domain layer: triage rules, thresholds and ground-truth metrics.

Nothing in this package may import FastAPI, Starlette or Pydantic. It works
on any object that exposes the attributes in ``models.TelemetryLike``, which
keeps the rules unit-testable and reusable from a CLI, stream processor or
batch job without the HTTP stack.
"""

from sensor_gateway.domain.models import HealthStatus, SecurityStatus, TelemetryLike, TriageResult
from sensor_gateway.domain.thresholds import DEFAULT_THRESHOLDS, TriageThresholds
from sensor_gateway.domain.triage import evaluate_health, evaluate_security, triage

__all__ = [
    "DEFAULT_THRESHOLDS",
    "HealthStatus",
    "SecurityStatus",
    "TelemetryLike",
    "TriageResult",
    "TriageThresholds",
    "evaluate_health",
    "evaluate_security",
    "triage",
]
