"""Operator action recommendations derived from a triage result.

Security actions come first: a compromised node is an incident regardless of
its hardware condition. COMPROMISED explicitly points the operator at the
Dutch Cyberbeveiligingswet (NIS2) reporting duty, whose 24-hour early-warning
clock starts once the organisation becomes aware of a significant incident.
"""

from __future__ import annotations

from sensor_gateway.domain.models import HealthStatus, SecurityStatus, TriageResult

_SECURITY_ACTIONS: dict[SecurityStatus, str] = {
    SecurityStatus.COMPROMISED: (
        "Isolate the node from the network, rotate its credentials and open an incident; "
        "assess whether this is a significant incident under the Cbw/NIS2 "
        "(early warning to NCSC/CSIRT within 24 h)."
    ),
    SecurityStatus.SUSPICIOUS: (
        "Review authentication logs and suspicious packet captures; raise monitoring level."
    ),
}

# Keyed by the metric name that starts each reason string produced in triage.py.
_HEALTH_ACTIONS: dict[str, str] = {
    "Packet_Drop_Rate": "check radio link / interference and routing path",
    "Residual_Energy": "schedule battery replacement or recharge",
    "CPU_Usage": "inspect running workload and firmware for runaway processes",
    "Transmission_Delay_ms": "check hop count and congestion on the route to the gateway",
}


def build_recommendation(result: TriageResult) -> str:
    """Return one concise, human-readable action string for the operator."""
    parts: list[str] = []

    security_action = _SECURITY_ACTIONS.get(result.security)
    if security_action:
        parts.append(security_action)

    if result.health is not HealthStatus.HEALTHY:
        # De-duplicate while keeping rule order stable.
        actions = list(
            dict.fromkeys(
                _HEALTH_ACTIONS[reason.split(" ", 1)[0]]
                for reason in result.health_reasons
                if reason.split(" ", 1)[0] in _HEALTH_ACTIONS
            )
        )
        prefix = "Dispatch field maintenance" if result.health is HealthStatus.CRITICAL else "Monitor"
        parts.append(f"{prefix}: {'; '.join(actions)}.")

    return " ".join(parts) if parts else "No action required; node within normal operating bounds."
