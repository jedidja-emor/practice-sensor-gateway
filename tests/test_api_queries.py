"""API integration tests for node queries, filters, 404s and the fleet summary."""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from tests.conftest import make_row

FLEET = [
    make_row(Node_ID="n-ok", Cluster_Head_Status=1, Anomaly_Status="Normal"),
    make_row(Node_ID="n-crit", Residual_Energy=5, Anomaly_Status="Node Failure"),
    make_row(Node_ID="n-pwned", Unauthorized_Access_Flag="true", Cluster_Head_Status=1,
             Anomaly_Status="Blackhole Attack"),
    make_row(Node_ID="n-warn", CPU_Usage=80, Failed_Login_Attempts=2, Anomaly_Status="Normal"),
    make_row(Node_ID="n-missed", Anomaly_Status="Wormhole Attack", Isolation_Score=0.81),
    make_row(Node_ID="n-nolabel", Anomaly_Status="", Cluster_Head_Status=""),
]


@pytest.fixture
def fleet_client(client: TestClient) -> TestClient:
    report = client.post("/api/v1/ingest/json", json=FLEET).json()
    assert report["accepted_count"] == len(FLEET)
    return client


def ids(response) -> list[str]:
    assert response.status_code == 200
    return [node["node_id"] for node in response.json()]


def test_list_nodes_sorted_by_node_id(fleet_client: TestClient) -> None:
    assert ids(fleet_client.get("/api/v1/nodes")) == sorted(
        ["N-OK", "N-CRIT", "N-PWNED", "N-WARN", "N-MISSED", "N-NOLABEL"]
    )


@pytest.mark.parametrize(
    ("query", "expected"),
    [
        ("health=CRITICAL", ["N-CRIT"]),
        ("health=warning", ["N-WARN"]),  # case-insensitive filter
        ("security=COMPROMISED", ["N-PWNED"]),
        ("security=SUSPICIOUS", ["N-WARN"]),
        ("cluster_head=true", ["N-OK", "N-PWNED"]),
        ("cluster_head=false", ["N-CRIT", "N-MISSED", "N-WARN"]),  # unknown status excluded
        ("health=HEALTHY&security=COMPROMISED&cluster_head=true", ["N-PWNED"]),
        ("health=CRITICAL&security=COMPROMISED", []),
    ],
)
def test_list_nodes_filters(fleet_client: TestClient, query: str, expected: list[str]) -> None:
    assert ids(fleet_client.get(f"/api/v1/nodes?{query}")) == expected


@pytest.mark.parametrize("query", ["health=BROKEN", "security=meh", "cluster_head=maybe"])
def test_invalid_filter_returns_422(fleet_client: TestClient, query: str) -> None:
    assert fleet_client.get(f"/api/v1/nodes?{query}").status_code == 422


def test_get_node_is_case_and_space_insensitive(fleet_client: TestClient) -> None:
    for variant in ["N-PWNED", "n-pwned", "%20n-Pwned%20"]:
        response = fleet_client.get(f"/api/v1/nodes/{variant}")
        assert response.status_code == 200
        assert response.json()["node_id"] == "N-PWNED"


def test_get_node_detail_content(fleet_client: TestClient) -> None:
    node = fleet_client.get("/api/v1/nodes/n-pwned").json()
    assert node["health"] == "HEALTHY"
    assert node["security"] == "COMPROMISED"
    assert node["security_reasons"] == ["Unauthorized_Access_Flag is set"]
    assert "Cbw/NIS2" in node["recommendation"]
    assert node["metrics"]["cpu_usage"] == 30.0
    assert node["metrics"]["unauthorized_access_flag"] is True
    assert node["timestamp"] == "2024-01-01T00:00:00Z"
    assert "ingested_at" in node


def test_get_unknown_node_returns_404(fleet_client: TestClient) -> None:
    response = fleet_client.get("/api/v1/nodes/does-not-exist")
    assert response.status_code == 404
    assert "not found" in response.json()["detail"]


def test_empty_fleet(client: TestClient) -> None:
    assert client.get("/api/v1/nodes").json() == []
    summary = client.get("/api/v1/fleet/summary").json()
    assert summary["total_nodes"] == 0
    assert summary["ground_truth"]["agreement_rate"] is None


def test_fleet_summary(fleet_client: TestClient) -> None:
    summary = fleet_client.get("/api/v1/fleet/summary").json()
    assert summary["total_nodes"] == 6
    assert summary["health"] == {"HEALTHY": 4, "WARNING": 1, "CRITICAL": 1}
    assert summary["security"] == {"CLEAR": 4, "SUSPICIOUS": 1, "COMPROMISED": 1}

    truth = summary["ground_truth"]
    # Labelled: ok(TN) crit(TP) pwned(TP) warn(FP) missed(FN); nolabel excluded.
    assert truth["labelled_nodes"] == 5 and truth["unlabelled_nodes"] == 1
    assert (truth["true_positive"], truth["false_negative"]) == (2, 1)
    assert (truth["false_positive"], truth["true_negative"]) == (1, 1)
    assert truth["recall"] == pytest.approx(2 / 3, abs=1e-4)
    assert truth["mean_isolation_score_false_negatives"] == 0.81
    per_label = {d["label"]: d["detection_rate"] for d in truth["per_label"]}
    assert per_label["Wormhole Attack"] == 0.0 and per_label["Blackhole Attack"] == 1.0


def test_healthz(client: TestClient) -> None:
    assert client.get("/healthz").json() == {"status": "ok"}
