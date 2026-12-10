import pytest

from backend import database


# ============================================================
# TEMPORARY DATABASE FIXTURE
# ============================================================

@pytest.fixture
def isolated_database(monkeypatch, tmp_path):

    test_database_path = tmp_path / "test_netwatch.db"

    monkeypatch.setattr(
        database,
        "DATABASE_PATH",
        str(test_database_path),
    )

    database.initialize_database()

    return database


# ============================================================
# DEVICE REGISTRATION TESTS
# ============================================================

def test_device_registration_creates_unique_device(
    isolated_database,
):

    db = isolated_database

    device = db.register_device("Test-PC")

    assert device["device_name"] == "Test-PC"

    assert device["status"] == "ACTIVE"

    assert device["device_id"]

    assert device["device_token"]

    assert device["registered_at"]


def test_multiple_devices_receive_unique_ids(
    isolated_database,
):

    db = isolated_database

    device_a = db.register_device("Computer-A")

    device_b = db.register_device("Computer-B")

    assert device_a["device_id"] != device_b["device_id"]

    assert device_a["device_token"] != device_b["device_token"]


# ============================================================
# DEVICE AUTHENTICATION TESTS
# ============================================================

def test_valid_device_token_authenticates(
    isolated_database,
):

    db = isolated_database

    device = db.register_device("Test-PC")

    authenticated = db.authenticate_device(
        device["device_token"]
    )

    assert authenticated is not None

    assert authenticated["device_id"] == device["device_id"]

    assert authenticated["device_name"] == "Test-PC"

    assert authenticated["status"] == "ACTIVE"


def test_invalid_device_token_is_rejected(
    isolated_database,
):

    db = isolated_database

    result = db.authenticate_device(
        "incorrect-token"
    )

    assert result is None


def test_revoked_device_token_is_rejected(
    isolated_database,
):

    db = isolated_database

    device = db.register_device("Test-PC")

    db.update_device_status(
        device["device_id"],
        "REVOKED",
    )

    result = db.authenticate_device(
        device["device_token"]
    )

    assert result is None


def test_inactive_device_token_is_rejected(
    isolated_database,
):

    db = isolated_database

    device = db.register_device("Test-PC")

    db.update_device_status(
        device["device_id"],
        "INACTIVE",
    )

    result = db.authenticate_device(
        device["device_token"]
    )

    assert result is None


# ============================================================
# DEVICE RETRIEVAL TESTS
# ============================================================

def test_get_device_returns_safe_information(
    isolated_database,
):

    db = isolated_database

    device = db.register_device("Test-PC")

    result = db.get_device(
        device["device_id"]
    )

    assert result is not None

    assert result["device_name"] == "Test-PC"

    assert "device_token" not in result

    assert "device_token_hash" not in result


def test_get_all_devices_returns_registered_devices(
    isolated_database,
):

    db = isolated_database

    db.register_device("Computer-A")

    db.register_device("Computer-B")

    devices = db.get_all_devices()

    assert len(devices) == 2

    names = {
        device["device_name"]
        for device in devices
    }

    assert names == {
        "Computer-A",
        "Computer-B",
    }


# ============================================================
# CONNECTION HISTORY TEST HELPERS
# ============================================================

def create_connection_record(
    device_id=None,
    remote_ip="8.8.8.8",
):

    return {
        "timestamp": database.current_timestamp(),
        "local_ip": "192.168.1.10",
        "local_port": 50000,
        "remote_ip": remote_ip,
        "remote_port": 443,
        "status": "ESTABLISHED",
        "pid": 1234,
        "process_name": "test.exe",
        "process_path": "C:\\Test\\test.exe",
        "risk_score": 10,
        "risk_reasons": [],
        "traffic_type": "EXTERNAL",
        "protocol": "TCP",
        "device_id": device_id,
    }


# ============================================================
# CONNECTION INSERTION TESTS
# ============================================================

def test_connection_is_saved_for_registered_device(
    isolated_database,
):

    db = isolated_database

    device = db.register_device("Computer-A")

    record = create_connection_record(
        device["device_id"]
    )

    db.insert_connection(record)

    connections = db.get_all_connections(
        device_id=device["device_id"]
    )

    assert len(connections) == 1

    assert connections[0]["device_id"] == device["device_id"]

    assert connections[0]["remote_ip"] == "8.8.8.8"


def test_connection_history_separates_devices(
    isolated_database,
):

    db = isolated_database

    device_a = db.register_device("Computer-A")

    device_b = db.register_device("Computer-B")

    db.insert_connection(
        create_connection_record(
            device_a["device_id"],
            "8.8.8.8",
        )
    )

    db.insert_connection(
        create_connection_record(
            device_b["device_id"],
            "1.1.1.1",
        )
    )

    connections_a = db.get_all_connections(
        device_id=device_a["device_id"]
    )

    connections_b = db.get_all_connections(
        device_id=device_b["device_id"]
    )

    assert len(connections_a) == 1

    assert len(connections_b) == 1

    assert connections_a[0]["remote_ip"] == "8.8.8.8"

    assert connections_b[0]["remote_ip"] == "1.1.1.1"


def test_connection_rejects_invalid_device_id(
    isolated_database,
):

    db = isolated_database

    record = create_connection_record(
        "invalid-device-id"
    )

    with pytest.raises(ValueError):

        db.insert_connection(record)


def test_connection_rejects_revoked_device(
    isolated_database,
):

    db = isolated_database

    device = db.register_device("Computer-A")

    db.update_device_status(
        device["device_id"],
        "REVOKED",
    )

    record = create_connection_record(
        device["device_id"]
    )

    with pytest.raises(ValueError):

        db.insert_connection(record)


def test_legacy_connection_without_device_id_is_preserved(
    isolated_database,
):

    db = isolated_database

    record = create_connection_record(
        device_id=None
    )

    db.insert_connection(record)

    connections = db.get_all_connections()

    assert len(connections) == 1

    assert connections[0]["device_id"] is None


# ============================================================
# SECURITY EVENT TEST HELPERS
# ============================================================

def create_security_event(
    device_id=None,
):

    return {
        "timestamp": database.current_timestamp(),
        "event_type": "SUSPICIOUS_CONNECTION",
        "severity": "THREAT",
        "risk_score": 50,
        "remote_ip": "8.8.8.8",
        "remote_port": 7500,
        "process_name": "test.exe",
        "process_path": "C:\\Test\\test.exe",
        "pid": 1234,
        "description": "Test security event",
        "status": "NEW",
        "device_id": device_id,
    }


# ============================================================
# SECURITY EVENT INSERTION TESTS
# ============================================================

def test_security_event_is_saved_for_device(
    isolated_database,
):

    db = isolated_database

    device = db.register_device("Computer-A")

    event = create_security_event(
        device["device_id"]
    )

    db.insert_security_event(event)

    events = db.get_all_security_events(
        device_id=device["device_id"]
    )

    assert len(events) == 1

    assert events[0]["device_id"] == device["device_id"]

    assert events[0]["severity"] == "THREAT"


def test_security_events_are_separated_by_device(
    isolated_database,
):

    db = isolated_database

    device_a = db.register_device("Computer-A")

    device_b = db.register_device("Computer-B")

    db.insert_security_event(
        create_security_event(
            device_a["device_id"]
        )
    )

    db.insert_security_event(
        create_security_event(
            device_b["device_id"]
        )
    )

    events_a = db.get_all_security_events(
        device_id=device_a["device_id"]
    )

    events_b = db.get_all_security_events(
        device_id=device_b["device_id"]
    )

    assert len(events_a) == 1

    assert len(events_b) == 1

    assert events_a[0]["device_id"] == device_a["device_id"]

    assert events_b[0]["device_id"] == device_b["device_id"]


def test_security_event_rejects_revoked_device(
    isolated_database,
):

    db = isolated_database

    device = db.register_device("Computer-A")

    db.update_device_status(
        device["device_id"],
        "REVOKED",
    )

    event = create_security_event(
        device["device_id"]
    )

    with pytest.raises(ValueError):

        db.insert_security_event(event)


def test_legacy_security_event_without_device_id_is_preserved(
    isolated_database,
):

    db = isolated_database

    db.insert_security_event(
        create_security_event()
    )

    events = db.get_all_security_events()

    assert len(events) == 1

    assert events[0]["device_id"] is None


# ============================================================
# SECURITY EVENT STATUS TESTS
# ============================================================

def test_security_event_status_can_be_updated(
    isolated_database,
):

    db = isolated_database

    device = db.register_device("Computer-A")

    db.insert_security_event(
        create_security_event(
            device["device_id"]
        )
    )

    events = db.get_all_security_events(
        device_id=device["device_id"]
    )

    event_id = events[0]["id"]

    updated = db.update_security_event_status(
        event_id,
        "ACKNOWLEDGED",
        device_id=device["device_id"],
    )

    assert updated is True

    event = db.get_security_event(
        event_id,
        device_id=device["device_id"],
    )

    assert event["status"] == "ACKNOWLEDGED"


def test_security_event_cannot_be_updated_for_wrong_device(
    isolated_database,
):

    db = isolated_database

    device_a = db.register_device("Computer-A")

    device_b = db.register_device("Computer-B")

    db.insert_security_event(
        create_security_event(
            device_a["device_id"]
        )
    )

    events = db.get_all_security_events(
        device_id=device_a["device_id"]
    )

    event_id = events[0]["id"]

    updated = db.update_security_event_status(
        event_id,
        "RESOLVED",
        device_id=device_b["device_id"],
    )

    assert updated is False


# ============================================================
# VALIDATION TESTS
# ============================================================

def test_invalid_device_uuid_is_rejected(
    isolated_database,
):

    db = isolated_database

    assert db.validate_device_id("invalid-id") is False


def test_invalid_device_status_is_rejected(
    isolated_database,
):

    db = isolated_database

    device = db.register_device("Computer-A")

    with pytest.raises(ValueError):

        db.update_device_status(
            device["device_id"],
            "UNKNOWN",
        )


# ============================================================
# EMPTY DEVICE REPORT TESTS
# ============================================================

def test_empty_device_report_is_saved_and_retrieved(
    isolated_database,
):

    db = isolated_database

    # Register a device.
    device = db.register_device("Empty-Report-PC")

    device_id = device["device_id"]

    # Submit an empty report.
    report = db.record_device_report(
        device_id=device_id,
        connections=[],
    )

    # Verify report metadata.
    assert report["report_id"]

    assert report["device_id"] == device_id

    assert report["received_connections"] == 0

    assert report["stored_connections"] == 0

    # Verify the report exists in the database.
    saved_report = db.get_latest_device_report(
        device_id
    )

    assert saved_report is not None

    assert saved_report["report_id"] == report["report_id"]

    # Verify the report contains no connections.
    connections = db.get_connections_for_report(
        report["report_id"]
    )

    assert connections == []

    # Verify the complete latest snapshot.
    snapshot = db.get_latest_device_snapshot(
        device_id
    )

    assert snapshot is not None

    assert snapshot["report_id"] == report["report_id"]

    assert snapshot["connections"] == []

    assert snapshot["received_connections"] == 0

    assert snapshot["stored_connections"] == 0

# ============================================================
# UNIQUE REPORT ID TEST
# ============================================================

def test_each_device_report_receives_a_unique_id(
    isolated_database,
):
    db = isolated_database

    # Register one device.
    device = db.register_device("Unique-Report-PC")
    device_id = device["device_id"]

    # Submit two reports from the same device.
    first_report = db.record_device_report(
        device_id=device_id,
        connections=[],
    )

    second_report = db.record_device_report(
        device_id=device_id,
        connections=[],
    )

    # Each report must have an ID.
    assert first_report["report_id"]
    assert second_report["report_id"]

    # The report IDs must be different.
    assert first_report["report_id"] != second_report["report_id"]

    # The latest report must be the second report.
    latest_report = db.get_latest_device_report(device_id)

    assert latest_report["report_id"] == second_report["report_id"]


# ============================================================
# REPORT HISTORY PRESERVATION TEST
# ============================================================

def test_new_report_does_not_delete_previous_reports(
    isolated_database,
):
    db = isolated_database

    # Register a device.
    device = db.register_device("Report-History-PC")
    device_id = device["device_id"]

    # Submit the first report.
    first_report = db.record_device_report(
        device_id=device_id,
        connections=[],
    )

    # Submit a second report.
    second_report = db.record_device_report(
        device_id=device_id,
        connections=[],
    )

    # Confirm both reports have different IDs.
    assert first_report["report_id"] != second_report["report_id"]

    # Confirm the first report still exists.
    saved_first_report = db.get_connections_for_report(
        first_report["report_id"]
    )

    assert saved_first_report == []

    # Confirm the latest report is the second report.
    latest_report = db.get_latest_device_report(device_id)

    assert latest_report["report_id"] == second_report["report_id"]

    # Confirm the first report remains stored.
    with db.get_connection() as connection:
        report_count = connection.execute(
            """
            SELECT COUNT(*)
            FROM device_reports
            WHERE device_id = ?
            """,
            (device_id,),
        ).fetchone()[0]

    assert report_count == 2


# ============================================================
# DEVICE REPORT ISOLATION TEST
# ============================================================

def test_latest_reports_are_isolated_between_devices(
    isolated_database,
):
    db = isolated_database

    # Register two separate devices.
    device_a = db.register_device("Device-A")
    device_b = db.register_device("Device-B")

    device_a_id = device_a["device_id"]
    device_b_id = device_b["device_id"]

    # Submit reports for both devices.
    report_a = db.record_device_report(
        device_id=device_a_id,
        connections=[],
    )

    report_b = db.record_device_report(
        device_id=device_b_id,
        connections=[],
    )

    # Retrieve the latest report for each device.
    latest_a = db.get_latest_device_report(device_a_id)
    latest_b = db.get_latest_device_report(device_b_id)

    # Each device must receive its own report.
    assert latest_a["report_id"] == report_a["report_id"]
    assert latest_b["report_id"] == report_b["report_id"]

    # The reports must not be mixed.
    assert latest_a["device_id"] == device_a_id
    assert latest_b["device_id"] == device_b_id

    assert latest_a["report_id"] != latest_b["report_id"]

    # Verify complete snapshots are also isolated.
    snapshot_a = db.get_latest_device_snapshot(device_a_id)
    snapshot_b = db.get_latest_device_snapshot(device_b_id)

    assert snapshot_a["device_id"] == device_a_id
    assert snapshot_b["device_id"] == device_b_id

    assert snapshot_a["report_id"] == report_a["report_id"]
    assert snapshot_b["report_id"] == report_b["report_id"]


# ============================================================
# CONNECTION-TO-REPORT ASSOCIATION TEST
# ============================================================

def test_connections_are_associated_with_correct_reports(
    isolated_database,
):
    db = isolated_database

    # Register a device.
    device = db.register_device("Connection-Report-PC")
    device_id = device["device_id"]

    # Prepare two connections for the first report.
    first_connections = [
        create_connection_record(
            device_id,
            "8.8.8.8",
        ),
        create_connection_record(
            device_id,
            "1.1.1.1",
        ),
    ]

    # Submit the first report.
    first_report = db.record_device_report(
        device_id=device_id,
        connections=first_connections,
    )

    # Prepare a different connection for the second report.
    second_connections = [
        create_connection_record(
            device_id,
            "9.9.9.9",
        ),
    ]

    # Submit the second report.
    second_report = db.record_device_report(
        device_id=device_id,
        connections=second_connections,
    )

    # Retrieve connections belonging to each report.
    saved_first_connections = db.get_connections_for_report(
        first_report["report_id"]
    )

    saved_second_connections = db.get_connections_for_report(
        second_report["report_id"]
    )

    # Verify the first report contains exactly its two connections.
    assert len(saved_first_connections) == 2

    assert {
        connection["remote_ip"]
        for connection in saved_first_connections
    } == {"8.8.8.8", "1.1.1.1"}

    # Verify the second report contains only its own connection.
    assert len(saved_second_connections) == 1

    assert saved_second_connections[0]["remote_ip"] == "9.9.9.9"

    # Verify report IDs are correctly associated.
    assert all(
        connection["report_id"] == first_report["report_id"]
        for connection in saved_first_connections
    )

    assert (
        saved_second_connections[0]["report_id"]
        == second_report["report_id"]
    )

# ============================================================
# REVOKED DEVICE REPORT TEST
# ============================================================

def test_revoked_device_cannot_submit_report(
    isolated_database,
):
    db = isolated_database

    # Register a device.
    device = db.register_device("Revoked-Report-PC")
    device_id = device["device_id"]

    # Revoke the device.
    db.update_device_status(
        device_id,
        "REVOKED",
    )

    # Attempt to submit a report.
    with pytest.raises(ValueError):
        db.record_device_report(
            device_id=device_id,
            connections=[],
        )

    # Verify that no report was created.
    latest_report = db.get_latest_device_report(device_id)

    assert latest_report is None

# ============================================================
# INVALID DEVICE ID REPORT TEST
# ============================================================

def test_report_rejects_invalid_device_id(
    isolated_database,
):
    db = isolated_database

    # Attempt to submit a report using an invalid device ID.
    with pytest.raises(ValueError):
        db.record_device_report(
            device_id="invalid-device-id",
            connections=[],
        )

# ============================================================
# MALFORMED REPORT VALIDATION TESTS
# ============================================================

@pytest.mark.parametrize(
    "invalid_connections",
    [
        None,
        {},
        "invalid",
        123,
    ],
)
def test_report_rejects_non_list_connections(
    isolated_database,
    invalid_connections,
):
    db = isolated_database

    device = db.register_device("Invalid-Report-PC")

    with pytest.raises(ValueError):
        db.record_device_report(
            device_id=device["device_id"],
            connections=invalid_connections,
        )

    assert db.get_latest_device_report(
        device["device_id"]
    ) is None


def test_report_rejects_non_dictionary_connection(
    isolated_database,
):
    db = isolated_database

    device = db.register_device("Invalid-Record-PC")

    with pytest.raises(ValueError):
        db.record_device_report(
            device_id=device["device_id"],
            connections=["invalid-record"],
        )

    assert db.get_latest_device_report(
        device["device_id"]
    ) is None


def test_report_rejects_connection_without_timestamp(
    isolated_database,
):
    db = isolated_database

    device = db.register_device("Missing-Timestamp-PC")

    record = create_connection_record(
        device["device_id"]
    )

    record.pop("timestamp")

    with pytest.raises(ValueError):
        db.record_device_report(
            device_id=device["device_id"],
            connections=[record],
        )

    assert db.get_latest_device_report(
        device["device_id"]
    ) is None


def test_report_rejects_invalid_risk_reasons(
    isolated_database,
):
    db = isolated_database

    device = db.register_device("Invalid-Risk-PC")

    record = create_connection_record(
        device["device_id"]
    )

    record["risk_reasons"] = "invalid"

    with pytest.raises(ValueError):
        db.record_device_report(
            device_id=device["device_id"],
            connections=[record],
        )

    assert db.get_latest_device_report(
        device["device_id"]
    ) is None

# ============================================================
# REPORT ATOMIC VALIDATION TEST
# ============================================================

def test_invalid_connection_prevents_partial_report_storage(
    isolated_database,
):
    db = isolated_database

    device = db.register_device("Atomic-Report-PC")
    device_id = device["device_id"]

    # First connection is valid.
    valid_record = create_connection_record(device_id)

    # Second connection is invalid because its timestamp is missing.
    invalid_record = create_connection_record(device_id)
    invalid_record.pop("timestamp")

    with pytest.raises(ValueError):
        db.record_device_report(
            device_id=device_id,
            connections=[
                valid_record,
                invalid_record,
            ],
        )

    # No report should have been saved.
    assert db.get_latest_device_report(device_id) is None

    # No partial connections should have been saved.
    with db.get_connection() as conn:
        report_count = conn.execute(
            "SELECT COUNT(*) FROM device_reports WHERE device_id = ?",
            (device_id,),
        ).fetchone()[0]

        connection_count = conn.execute(
            "SELECT COUNT(*) FROM connection_history WHERE device_id = ?",
            (device_id,),
        ).fetchone()[0]

    assert report_count == 0
    assert connection_count == 0


# ============================================================
# SAME-SECOND REPORT ORDERING TEST
# ============================================================

def test_latest_report_is_correct_when_timestamps_match(
    isolated_database,
):
    db = isolated_database

    device = db.register_device("Same-Second-PC")
    device_id = device["device_id"]

    first_report = db.record_device_report(
        device_id=device_id,
        connections=[],
    )

    second_report = db.record_device_report(
        device_id=device_id,
        connections=[],
    )

    # Both reports should have the same timestamp.
    assert first_report["timestamp"] == second_report["timestamp"]

    # The second report should still be identified as latest.
    latest_report = db.get_latest_device_report(device_id)

    assert latest_report["report_id"] == second_report["report_id"]


# ============================================================
# REPORT CONNECTION COUNT AND LOOPBACK FILTER TEST
# ============================================================

def test_report_counts_received_and_stored_connections_correctly(
    isolated_database,
):
    db = isolated_database

    device = db.register_device("Connection-Count-PC")
    device_id = device["device_id"]

    connections = [
        create_connection_record(
            device_id,
            remote_ip="8.8.8.8",
        ),
        create_connection_record(
            device_id,
            remote_ip="1.1.1.1",
        ),
        create_connection_record(
            device_id,
            remote_ip="127.0.0.1",
        ),
        create_connection_record(
            device_id,
            remote_ip="::1",
        ),
        create_connection_record(
            device_id,
            remote_ip="localhost",
        ),
    ]

    report = db.record_device_report(
        device_id=device_id,
        connections=connections,
    )

    # All five connections were received.
    assert report["received_connections"] == 5

    # Loopback connections should not be stored.
    assert report["stored_connections"] == 2

    # Verify only the two external connections were saved.
    saved_connections = db.get_connections_for_report(
        report["report_id"]
    )

    assert len(saved_connections) == 2

    saved_ips = {
        connection["remote_ip"]
        for connection in saved_connections
    }

    assert saved_ips == {"8.8.8.8", "1.1.1.1"}


# ============================================================
# LATEST SNAPSHOT CONNECTION ISOLATION TEST
# ============================================================

def test_latest_snapshot_contains_only_latest_report_connections(
    isolated_database,
):
    db = isolated_database

    device = db.register_device("Snapshot-Isolation-PC")
    device_id = device["device_id"]

    # Submit the first report.
    first_report = db.record_device_report(
        device_id=device_id,
        connections=[
            create_connection_record(
                device_id,
                remote_ip="8.8.8.8",
            )
        ],
    )

    # Submit the second report with a different connection.
    second_report = db.record_device_report(
        device_id=device_id,
        connections=[
            create_connection_record(
                device_id,
                remote_ip="1.1.1.1",
            )
        ],
    )

    snapshot = db.get_latest_device_snapshot(device_id)

    assert snapshot is not None

    # Latest snapshot must belong to the second report.
    assert snapshot["report_id"] == second_report["report_id"]

    # It must not contain the first report's connection.
    assert len(snapshot["connections"]) == 1

    assert snapshot["connections"][0]["remote_ip"] == "1.1.1.1"

    # The first report must still exist independently.
    first_connections = db.get_connections_for_report(
        first_report["report_id"]
    )

    assert len(first_connections) == 1
    assert first_connections[0]["remote_ip"] == "8.8.8.8"


# ============================================================
# INVALID DEVICE SNAPSHOT TEST
# ============================================================

def test_latest_snapshot_returns_none_for_invalid_device_id(
    isolated_database,
):
    db = isolated_database

    snapshot = db.get_latest_device_snapshot(
        "invalid-device-id"
    )

    assert snapshot is None


# ============================================================
# REPEATED DEVICE REPORT SUBMISSION TEST
# ============================================================

def test_repeated_submissions_create_separate_reports(
    isolated_database,
):

    db = isolated_database

    # Register a device.
    device = db.register_device(
        "Repeated-Submission-PC"
    )

    device_id = device["device_id"]

    # First submission.
    first_connection = create_connection_record(
        device_id=device_id,
        remote_ip="8.8.8.8",
    )

    first_report = db.record_device_report(
        device_id,
        [first_connection],
    )

    # Second submission.
    second_connection = create_connection_record(
        device_id=device_id,
        remote_ip="1.1.1.1",
    )

    second_report = db.record_device_report(
        device_id,
        [second_connection],
    )

    # Both submissions must have different report IDs.
    assert first_report["report_id"] != second_report["report_id"]

    # Retrieve the connections belonging to each report.
    first_saved_connections = db.get_connections_for_report(
        first_report["report_id"]
    )

    second_saved_connections = db.get_connections_for_report(
        second_report["report_id"]
    )

    # Previous report must remain unchanged.
    assert len(first_saved_connections) == 1
    assert first_saved_connections[0]["remote_ip"] == "8.8.8.8"

    # Second report must contain its own connection.
    assert len(second_saved_connections) == 1
    assert second_saved_connections[0]["remote_ip"] == "1.1.1.1"


def test_failed_connection_insertion_rolls_back_entire_report(
    isolated_database,
):
    import sqlite3

    db = isolated_database

    device = db.register_device("ROLLBACK_TEST_DEVICE")
    device_id = device["device_id"]

    # Fail the second connection insertion.
    # The first connection should already have been inserted.
    with db.get_connection() as connection:
        connection.execute(
            """
            CREATE TRIGGER fail_second_connection_insert

            BEFORE INSERT ON connection_history

            WHEN (
                SELECT COUNT(*)
                FROM connection_history
                WHERE device_id = NEW.device_id
            ) >= 1

            BEGIN
                SELECT RAISE(
                    ABORT,
                    'Simulated connection insertion failure'
                );
            END;
            """
        )

    connections = [
        create_connection_record(device_id=device_id),
        create_connection_record(device_id=device_id),
    ]

    # The second insertion must fail.
    with pytest.raises(sqlite3.IntegrityError):
        db.record_device_report(device_id, connections)

    # Verify that the entire transaction was rolled back.
    with db.get_connection() as connection:
        report_count = connection.execute(
            """
            SELECT COUNT(*)
            FROM device_reports
            WHERE device_id = ?
            """,
            (device_id,),
        ).fetchone()[0]

        connection_count = connection.execute(
            """
            SELECT COUNT(*)
            FROM connection_history
            WHERE device_id = ?
            """,
            (device_id,),
        ).fetchone()[0]

    assert report_count == 0
    assert connection_count == 0