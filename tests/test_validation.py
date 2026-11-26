"""Unit tests for normalization, bounds and CSV parsing."""

from __future__ import annotations

from datetime import UTC, datetime

import pytest

from sensor_gateway.ingestion import CsvFormatError, read_csv_rows, validate_row
from tests.conftest import make_row


def test_valid_row_is_normalized() -> None:
    result = validate_row(1, make_row(Node_ID="  node_104 ", Sensor_Type=" vibration "))
    assert result.rejected is None
    record = result.record
    assert record.node_id == "NODE_104"
    assert record.sensor_type == "VIBRATION"
    assert record.timestamp == datetime(2024, 1, 1, tzinfo=UTC)
    assert record.unauthorized_access_flag is False


def test_integer_node_id_from_json_becomes_string() -> None:
    assert validate_row(1, make_row(Node_ID=1001)).record.node_id == "1001"


def test_offset_timestamp_is_converted_to_utc() -> None:
    record = validate_row(1, make_row(Timestamp="2024-01-01T07:00:00+07:00")).record
    assert record.timestamp == datetime(2024, 1, 1, 0, 0, tzinfo=UTC)
    assert record.timestamp.tzinfo is UTC


@pytest.mark.parametrize("value", ["1", 1, "true", "TRUE", "yes", True])
def test_truthy_flags(value) -> None:
    assert validate_row(1, make_row(Unauthorized_Access_Flag=value)).record.unauthorized_access_flag


@pytest.mark.parametrize("value", ["0", 0, "false", "no", False])
def test_falsy_flags(value) -> None:
    record = validate_row(1, make_row(Unauthorized_Access_Flag=value)).record
    assert record.unauthorized_access_flag is False


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("CPU_Usage", 142.5),
        ("CPU_Usage", -1),
        ("Memory_Usage", 100.1),
        ("Packet_Drop_Rate", -0.4),
        ("Packet_Drop_Rate", 25.0),  # percent scale is not accepted
        ("Residual_Energy", -0.1),
        ("Failed_Login_Attempts", -1),
        ("Failed_Login_Attempts", 2.5),
        ("Suspicious_Packet_Count", "many"),
        ("Retransmission_Count", -3),
        ("Signal_Strength", 5.0),
        ("CPU_Usage", "nan"),
        ("Unauthorized_Access_Flag", "maybe"),
    ],
)
def test_out_of_bounds_values_are_rejected(field: str, value) -> None:
    result = validate_row(7, make_row(**{field: value}))
    assert result.record is None
    assert result.rejected.row_number == 7
    assert any(err.startswith(field) for err in result.rejected.errors)


def test_boundary_values_are_accepted() -> None:
    record = validate_row(
        1, make_row(CPU_Usage=100.0, Memory_Usage=0.0, Packet_Drop_Rate=1.0, Residual_Energy=0.0)
    ).record
    assert record is not None


@pytest.mark.parametrize("node_id", ["", "   ", None])
def test_blank_node_id_is_rejected(node_id) -> None:
    result = validate_row(1, make_row(Node_ID=node_id))
    assert result.rejected.node_id is None
    assert "Node_ID: Node_ID must not be empty" in result.rejected.errors


def test_malformed_timestamp_is_rejected() -> None:
    result = validate_row(1, make_row(Timestamp="not-a-timestamp"))
    assert any(err.startswith("Timestamp") for err in result.rejected.errors)


def test_unknown_sensor_type_is_rejected() -> None:
    result = validate_row(1, make_row(Sensor_Type="Radar"))
    assert any("unknown Sensor_Type 'Radar'" in err for err in result.rejected.errors)


def test_all_errors_are_reported_together() -> None:
    result = validate_row(1, make_row(CPU_Usage=142.5, Packet_Drop_Rate=-0.4))
    assert len(result.rejected.errors) == 2


def test_blank_optional_cell_is_treated_as_missing() -> None:
    record = validate_row(1, make_row(Signal_Strength="", Anomaly_Status="  ")).record
    assert record.signal_strength is None and record.anomaly_status is None


def test_missing_required_field_is_rejected() -> None:
    row = make_row()
    del row["CPU_Usage"]
    assert validate_row(1, row).rejected.errors == ["CPU_Usage: Field required"]


def test_non_object_json_row_is_rejected() -> None:
    result = validate_row(3, ["not", "an", "object"])
    assert result.rejected.errors == ["row: expected a JSON object, got list"]


def test_snake_case_keys_are_accepted() -> None:
    row = {
        "node_id": "x1",
        "timestamp": "2024-01-01T00:00:00Z",
        "sensor_type": "gas",
        "packet_drop_rate": 0.1,
        "transmission_delay_ms": 10,
        "residual_energy": 50,
        "cpu_usage": 10,
        "failed_login_attempts": 0,
        "unauthorized_access_flag": False,
        "suspicious_packet_count": 0,
    }
    assert validate_row(1, row).record.node_id == "X1"


# --- CSV reader ---------------------------------------------------------------


def test_csv_reader_numbers_rows_and_skips_blank_lines() -> None:
    content = b"\xef\xbb\xbfNode_ID, CPU_Usage\n1,10\n\n2,20\n"
    rows = list(read_csv_rows(content))
    assert [n for n, _ in rows] == [1, 2]
    assert rows[1][1] == {"Node_ID": "2", "CPU_Usage": "20"}


def test_csv_reader_flags_extra_cells() -> None:
    (_, row), = list(read_csv_rows(b"Node_ID\n1,surplus\n"))
    assert validate_row(1, row).rejected.errors == ["row: more cells than header columns"]


@pytest.mark.parametrize("content", [b"", b"\xff\xfe\x00bad"])
def test_csv_reader_rejects_unreadable_files(content: bytes) -> None:
    with pytest.raises(CsvFormatError):
        read_csv_rows(content)
