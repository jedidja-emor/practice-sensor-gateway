"""Dual-axis triage rules (pure functions, zero HTTP dependencies).

Operational health and security posture are evaluated *independently*: a
node can be HEALTHY yet COMPROMISED (an attacker on a well-running node), or
CRITICAL yet CLEAR (a dying battery). Mixing the two would hide one behind
the other.

Each rule returns the status plus the list of rules that fired, so the API
can explain *why* a node was flagged.
"""

from __future__ import annotations

from sensor_gateway.domain.models import HealthStatus, SecurityStatus, TelemetryLike, TriageResult
from sensor_gateway.domain.thresholds import DEFAULT_THRESHOLDS, TriageThresholds


def evaluate_health(
    record: TelemetryLike, thresholds: TriageThresholds = DEFAULT_THRESHOLDS
) -> tuple[HealthStatus, list[str]]:
    """Classify operational health.

    CRITICAL if any critical rule fires, else WARNING if any warning rule
    fires, else HEALTHY. Only the reasons of the winning severity are
    returned (a CRITICAL node does not also list its warning-level hits).

    Rules:
        CRITICAL: drop rate > critical | residual energy < 15 |
                  CPU >= 90 | delay > 250 ms
        WARNING : drop rate > warning  | residual energy < 30 |
                  CPU >= 75 | delay > 120 ms
    """
    t = thresholds
    critical: list[str] = []
    if record.packet_drop_rate > t.drop_rate_critical:
        critical.append(f"Packet_Drop_Rate {record.packet_drop_rate:g} > {t.drop_rate_critical:g}")
    if record.residual_energy < t.residual_energy_critical:
        critical.append(f"Residual_Energy {record.residual_energy:g} < {t.residual_energy_critical:g}")
    if record.cpu_usage >= t.cpu_critical:
        critical.append(f"CPU_Usage {record.cpu_usage:g} >= {t.cpu_critical:g}")
    if record.transmission_delay_ms > t.delay_critical_ms:
        critical.append(
            f"Transmission_Delay_ms {record.transmission_delay_ms:g} > {t.delay_critical_ms:g}"
        )
    if critical:
        return HealthStatus.CRITICAL, critical

    warning: list[str] = []
    if record.packet_drop_rate > t.drop_rate_warning:
        warning.append(f"Packet_Drop_Rate {record.packet_drop_rate:g} > {t.drop_rate_warning:g}")
    if record.residual_energy < t.residual_energy_warning:
        warning.append(f"Residual_Energy {record.residual_energy:g} < {t.residual_energy_warning:g}")
    if record.cpu_usage >= t.cpu_warning:
        warning.append(f"CPU_Usage {record.cpu_usage:g} >= {t.cpu_warning:g}")
    if record.transmission_delay_ms > t.delay_warning_ms:
        warning.append(
            f"Transmission_Delay_ms {record.transmission_delay_ms:g} > {t.delay_warning_ms:g}"
        )
    if warning:
        return HealthStatus.WARNING, warning

    return HealthStatus.HEALTHY, []


def evaluate_security(
    record: TelemetryLike, thresholds: TriageThresholds = DEFAULT_THRESHOLDS
) -> tuple[SecurityStatus, list[str]]:
    """Classify security posture.

    Rules:
        COMPROMISED: Unauthorized_Access_Flag | Failed_Login_Attempts >= 5
        SUSPICIOUS : 1 <= Failed_Login_Attempts < 5 | Suspicious_Packet_Count >= 10
        CLEAR      : otherwise
    """
    t = thresholds
    compromised: list[str] = []
    if record.unauthorized_access_flag:
        compromised.append("Unauthorized_Access_Flag is set")
    if record.failed_login_attempts >= t.failed_logins_compromised:
        compromised.append(
            f"Failed_Login_Attempts {record.failed_login_attempts} >= {t.failed_logins_compromised}"
        )
    if compromised:
        return SecurityStatus.COMPROMISED, compromised

    suspicious: list[str] = []
    # Upper bound is implied: >= failed_logins_compromised already returned above.
    if record.failed_login_attempts >= t.failed_logins_suspicious:
        suspicious.append(
            f"Failed_Login_Attempts {record.failed_login_attempts} >= {t.failed_logins_suspicious}"
        )
    if record.suspicious_packet_count >= t.suspicious_packets_suspicious:
        suspicious.append(
            f"Suspicious_Packet_Count {record.suspicious_packet_count} >= "
            f"{t.suspicious_packets_suspicious}"
        )
    if suspicious:
        return SecurityStatus.SUSPICIOUS, suspicious

    return SecurityStatus.CLEAR, []


def triage(record: TelemetryLike, thresholds: TriageThresholds = DEFAULT_THRESHOLDS) -> TriageResult:
    """Run both axes and bundle the result."""
    health, health_reasons = evaluate_health(record, thresholds)
    security, security_reasons = evaluate_security(record, thresholds)
    return TriageResult(
        health=health,
        security=security,
        health_reasons=tuple(health_reasons),
        security_reasons=tuple(security_reasons),
    )
