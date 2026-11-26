"""Unit tests for the pure domain layer: threshold boundaries on both axes."""

from __future__ import annotations

import ast
import pathlib
from dataclasses import dataclass, replace

import pytest

from sensor_gateway.domain import (
    HealthStatus,
    SecurityStatus,
    TriageThresholds,
    evaluate_health,
    evaluate_security,
    triage,
)
from sensor_gateway.domain.ground_truth import compare_with_ground_truth
from sensor_gateway.domain.recommendations import build_recommendation


@dataclass(frozen=True)
class Stub:
    """Plain stand-in for a telemetry record; proves the domain needs no Pydantic."""

    packet_drop_rate: float = 0.10
    residual_energy: float = 80.0
    cpu_usage: float = 40.0
    transmission_delay_ms: float = 50.0
    failed_login_attempts: int = 0
    unauthorized_access_flag: bool = False
    suspicious_packet_count: int = 0


BASE = Stub()


# --- Operational health boundaries -----------------------------------------


@pytest.mark.parametrize(
    ("changes", "expected"),
    [
        ({}, HealthStatus.HEALTHY),
        # Packet_Drop_Rate: strict ">" on calibrated 0.30 / 0.40
        ({"packet_drop_rate": 0.30}, HealthStatus.HEALTHY),
        ({"packet_drop_rate": 0.3001}, HealthStatus.WARNING),
        ({"packet_drop_rate": 0.40}, HealthStatus.WARNING),
        ({"packet_drop_rate": 0.4001}, HealthStatus.CRITICAL),
        # Residual_Energy: strict "<" on 30 / 15
        ({"residual_energy": 30.0}, HealthStatus.HEALTHY),
        ({"residual_energy": 29.99}, HealthStatus.WARNING),
        ({"residual_energy": 15.0}, HealthStatus.WARNING),
        ({"residual_energy": 14.99}, HealthStatus.CRITICAL),
        # CPU_Usage: inclusive ">=" on 75 / 90
        ({"cpu_usage": 74.99}, HealthStatus.HEALTHY),
        ({"cpu_usage": 75.0}, HealthStatus.WARNING),
        ({"cpu_usage": 89.99}, HealthStatus.WARNING),
        ({"cpu_usage": 90.0}, HealthStatus.CRITICAL),
        # Transmission_Delay_ms: strict ">" on 120 / 250
        ({"transmission_delay_ms": 120.0}, HealthStatus.HEALTHY),
        ({"transmission_delay_ms": 120.01}, HealthStatus.WARNING),
        ({"transmission_delay_ms": 250.0}, HealthStatus.WARNING),
        ({"transmission_delay_ms": 250.01}, HealthStatus.CRITICAL),
    ],
)
def test_health_boundaries(changes: dict, expected: HealthStatus) -> None:
    status, _ = evaluate_health(replace(BASE, **changes))
    assert status is expected


def test_critical_wins_over_warning_and_lists_only_critical_reasons() -> None:
    status, reasons = evaluate_health(replace(BASE, cpu_usage=95.0, residual_energy=20.0))
    assert status is HealthStatus.CRITICAL
    assert reasons == ["CPU_Usage 95 >= 90"]


# --- Security boundaries ------------------------------------------------------


@pytest.mark.parametrize(
    ("changes", "expected"),
    [
        ({}, SecurityStatus.CLEAR),
        ({"failed_login_attempts": 1}, SecurityStatus.SUSPICIOUS),
        ({"failed_login_attempts": 4}, SecurityStatus.SUSPICIOUS),
        ({"failed_login_attempts": 5}, SecurityStatus.COMPROMISED),
        ({"suspicious_packet_count": 9}, SecurityStatus.CLEAR),
        ({"suspicious_packet_count": 10}, SecurityStatus.SUSPICIOUS),
        ({"unauthorized_access_flag": True}, SecurityStatus.COMPROMISED),
        ({"unauthorized_access_flag": True, "failed_login_attempts": 0}, SecurityStatus.COMPROMISED),
    ],
)
def test_security_boundaries(changes: dict, expected: SecurityStatus) -> None:
    status, _ = evaluate_security(replace(BASE, **changes))
    assert status is expected


def test_axes_are_independent() -> None:
    """A dying-battery node can be CLEAR; an attacked node can be HEALTHY."""
    hardware_fault = triage(replace(BASE, residual_energy=5.0))
    assert (hardware_fault.health, hardware_fault.security) == (
        HealthStatus.CRITICAL,
        SecurityStatus.CLEAR,
    )
    intrusion = triage(replace(BASE, unauthorized_access_flag=True))
    assert (intrusion.health, intrusion.security) == (HealthStatus.HEALTHY, SecurityStatus.COMPROMISED)


def test_custom_thresholds_are_respected() -> None:
    strict = TriageThresholds(cpu_warning=30.0)
    status, _ = evaluate_health(BASE, strict)
    assert status is HealthStatus.WARNING


def test_inconsistent_thresholds_are_rejected() -> None:
    with pytest.raises(ValueError):
        TriageThresholds(cpu_warning=95.0, cpu_critical=90.0)


# --- Recommendations ----------------------------------------------------------


def test_recommendation_for_compromised_mentions_cbw_reporting() -> None:
    text = build_recommendation(triage(replace(BASE, unauthorized_access_flag=True)))
    assert "Isolate" in text and "24 h" in text


def test_recommendation_for_healthy_clear_node() -> None:
    assert build_recommendation(triage(BASE)).startswith("No action required")


def test_recommendation_for_critical_battery() -> None:
    text = build_recommendation(triage(replace(BASE, residual_energy=5.0)))
    assert text.startswith("Dispatch field maintenance") and "battery" in text


# --- Ground truth -------------------------------------------------------------


def test_ground_truth_confusion_matrix() -> None:
    flagged = triage(replace(BASE, cpu_usage=95.0))
    clean = triage(BASE)
    report = compare_with_ground_truth(
        [
            ("DoS Attack", None, flagged),  # TP
            ("Wormhole Attack", 0.9, clean),  # FN (with isolation score)
            ("Normal", None, flagged),  # FP
            ("Normal", None, clean),  # TN
            (None, None, clean),  # unlabelled
        ]
    )
    assert (report.true_positive, report.false_negative) == (1, 1)
    assert (report.false_positive, report.true_negative) == (1, 1)
    assert report.unlabelled_nodes == 1
    assert report.agreement_rate == 0.5
    assert report.recall == 0.5
    assert report.false_positive_rate == 0.5
    assert report.mean_isolation_score_false_negatives == 0.9
    assert {d.label: d.detection_rate for d in report.per_label}["Wormhole Attack"] == 0.0


def test_ground_truth_empty_input_has_undefined_rates() -> None:
    report = compare_with_ground_truth([])
    assert report.agreement_rate is None and report.recall is None


# --- Architecture guard -------------------------------------------------------


def test_domain_has_no_http_or_pydantic_imports() -> None:
    """Checklist item 1: the domain layer must stay framework-free."""
    forbidden = {"fastapi", "starlette", "pydantic", "uvicorn"}
    domain_dir = pathlib.Path(__file__).resolve().parents[1] / "sensor_gateway" / "domain"
    for path in domain_dir.glob("*.py"):
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                names = [alias.name for alias in node.names]
            elif isinstance(node, ast.ImportFrom):
                names = [node.module or ""]
            else:
                continue
            for name in names:
                assert name.split(".")[0] not in forbidden, f"{path.name} imports {name}"
