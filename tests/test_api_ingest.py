"""API integration tests for CSV/JSON ingestion and the injected fixture rows."""

from __future__ import annotations

from fastapi.testclient import TestClient

from tests.conftest import FIXTURE_CSV, make_row


def upload_fixture(client: TestClient) -> dict:
    with FIXTURE_CSV.open("rb") as handle:
        response = client.post("/api/v1/ingest/csv", files={"file": ("sample.csv", handle, "text/csv")})
    assert response.status_code == 200
    return response.json()


# --- Fixture: the 5 injected dirty rows ------------------------------------


def test_fixture_counts(client: TestClient) -> None:
    report = upload_fixture(client)
    assert report["total_rows"] == 505
    assert report["accepted_count"] == 502
    assert report["duplicate_count"] == 1  # row 1 vs original node 1001 row
    assert report["rejected_count"] == 2  # rows 4 and 5
    total = report["accepted_count"] + report["duplicate_count"] + report["rejected_count"]
    assert total == report["total_rows"]
    assert sum(report["operational_breakdown"].values()) == report["accepted_count"]
    assert sum(report["security_breakdown"].values()) == report["accepted_count"]


def test_fixture_bad_metrics_row_is_quarantined(client: TestClient) -> None:
    rejected = {r["row_number"]: r for r in upload_fixture(client)["rejected"]}
    row4 = rejected[4]
    assert row4["node_id"] == "9004"
    assert any(e.startswith("CPU_Usage") for e in row4["errors"])
    assert any(e.startswith("Packet_Drop_Rate") for e in row4["errors"])


def test_fixture_corrupt_meta_row_is_quarantined(client: TestClient) -> None:
    row5 = {r["row_number"]: r for r in upload_fixture(client)["rejected"]}[5]
    assert row5["node_id"] is None
    assert any(e.startswith("Node_ID") for e in row5["errors"])
    assert any(e.startswith("Timestamp") for e in row5["errors"])


def test_fixture_out_of_order_row_does_not_overwrite_latest(client: TestClient) -> None:
    upload_fixture(client)
    node = client.get("/api/v1/nodes/1001").json()
    assert node["timestamp"] == "2024-01-01T00:00:00Z"
    assert node["metrics"]["cpu_usage"] == 62.8  # not the delayed row's 99.0


def test_fixture_casing_row_is_normalized(client: TestClient) -> None:
    upload_fixture(client)
    node = client.get("/api/v1/nodes/node_104").json()
    assert node["node_id"] == "NODE_104"
    assert node["sensor_type"] == "VIBRATION"


def test_reingesting_same_file_is_idempotent(client: TestClient) -> None:
    upload_fixture(client)
    second = upload_fixture(client)
    assert second["accepted_count"] == 0
    assert second["duplicate_count"] == 503  # every valid row is now a duplicate
    assert second["rejected_count"] == 2
    assert client.get("/api/v1/fleet/summary").json()["total_events"] == 502


def test_quarantine_audit_trail(client: TestClient) -> None:
    upload_fixture(client)
    entries = client.get("/api/v1/quarantine").json()
    assert [e["row_number"] for e in entries] == [4, 5]
    assert entries[0]["raw"]["CPU_Usage"] == "142.5"
    assert entries[0]["ingested_at"].endswith("Z")


# --- CSV edge cases ------------------------------------------------------------


def test_unreadable_csv_returns_400(client: TestClient) -> None:
    response = client.post(
        "/api/v1/ingest/csv", files={"file": ("bad.csv", b"\xff\xfe\x00\x81", "text/csv")}
    )
    assert response.status_code == 400


def test_csv_missing_file_field_returns_422(client: TestClient) -> None:
    assert client.post("/api/v1/ingest/csv").status_code == 422


# --- JSON ingestion ------------------------------------------------------------


def test_json_partial_batch_returns_200(client: TestClient) -> None:
    payload = [
        make_row(Node_ID="A1"),
        make_row(Node_ID="A2", CPU_Usage=142.5),
        "not an object",
        make_row(Node_ID="A1"),  # duplicate of item 1
    ]
    response = client.post("/api/v1/ingest/json", json=payload)
    assert response.status_code == 200
    report = response.json()
    assert (report["accepted_count"], report["duplicate_count"], report["rejected_count"]) == (1, 1, 2)
    assert [r["row_number"] for r in report["rejected"]] == [2, 3]


def test_json_breakdowns_reflect_triage(client: TestClient) -> None:
    payload = [
        make_row(Node_ID="H"),
        make_row(Node_ID="W", CPU_Usage=80),
        make_row(Node_ID="C", Residual_Energy=5, Unauthorized_Access_Flag=1),
        make_row(Node_ID="S", Failed_Login_Attempts=2),
    ]
    report = client.post("/api/v1/ingest/json", json=payload).json()
    assert report["operational_breakdown"] == {"HEALTHY": 2, "WARNING": 1, "CRITICAL": 1}
    assert report["security_breakdown"] == {"CLEAR": 2, "SUSPICIOUS": 1, "COMPROMISED": 1}


def test_json_out_of_order_across_batches(client: TestClient) -> None:
    client.post("/api/v1/ingest/json", json=[make_row(Timestamp="2024-01-02 00:00:00", CPU_Usage=10)])
    late = client.post(
        "/api/v1/ingest/json", json=[make_row(Timestamp="2024-01-01 00:00:00", CPU_Usage=95)]
    ).json()
    assert late["accepted_count"] == 1  # stored as history
    node = client.get("/api/v1/nodes/2001").json()
    assert node["health"] == "HEALTHY" and node["metrics"]["cpu_usage"] == 10


def test_json_body_must_be_array(client: TestClient) -> None:
    assert client.post("/api/v1/ingest/json", json={"Node_ID": "x"}).status_code == 422


def test_empty_json_batch(client: TestClient) -> None:
    report = client.post("/api/v1/ingest/json", json=[]).json()
    assert report["total_rows"] == 0 and report["rejected"] == []
