"""Shared pytest fixtures and helpers."""

from __future__ import annotations

import pathlib
from typing import Any

import pytest
from fastapi.testclient import TestClient

FIXTURE_CSV = pathlib.Path(__file__).resolve().parents[1] / "data" / "sensor_sample_500.csv"


def make_row(**overrides: Any) -> dict[str, Any]:
    """A valid raw row (Kaggle column names) that triages HEALTHY / CLEAR.

    Override any column by keyword, e.g. ``make_row(CPU_Usage=95)``.
    """
    row: dict[str, Any] = {
        "Node_ID": "2001",
        "Timestamp": "2024-01-01 00:00:00",
        "Sensor_Type": "Temperature",
        "Packet_Rate": 120.0,
        "Packet_Drop_Rate": 0.05,
        "Transmission_Delay_ms": 40.0,
        "Energy_Consumption": 10.0,
        "Residual_Energy": 80.0,
        "Signal_Strength": -60.0,
        "Hop_Count": 3,
        "Neighbor_Count": 10,
        "CPU_Usage": 30.0,
        "Memory_Usage": 40.0,
        "Temperature_Value": 25.0,
        "Humidity_Value": 50.0,
        "Voltage_Level": 3.3,
        "Retransmission_Count": 1,
        "Route_Change_Frequency": 1.0,
        "Failed_Login_Attempts": 0,
        "Unauthorized_Access_Flag": 0,
        "Suspicious_Packet_Count": 0,
        "Traffic_Variance": 5.0,
        "Cluster_Head_Status": 0,
        "Mobility_Index": 1.0,
        "Anomaly_Status": "Normal",
    }
    row.update(overrides)
    return row


@pytest.fixture
def client() -> TestClient:
    """A TestClient over a fresh app (fresh in-memory repository per test)."""
    from sensor_gateway.api.app import create_app  # imported lazily: API is optional for unit tests

    return TestClient(create_app())
