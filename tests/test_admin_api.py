import pytest

from backend.app import app


# ============================================================
# TEST HELPERS
# ============================================================

def authenticated_client():

    app.config["TESTING"] = True

    client = app.test_client()

    # Simulate an authenticated administrator session.
    with client.session_transaction() as session:

        session["admin_authenticated"] = True

    return client


# ============================================================
# ADMINISTRATOR AUTHENTICATION
# ============================================================

@pytest.mark.parametrize(
    "endpoint",
    [
        "/api/devices",
        "/api/admin/latest-reports",
        "/api/admin/connections",
        "/api/admin/history",
        "/api/admin/security-events",
    ],
)
def test_admin_endpoints_reject_unauthenticated_requests(endpoint):

    app.config["TESTING"] = True

    client = app.test_client()

    response = client.get(endpoint)

    assert response.status_code == 401

    assert "error" in response.get_json()


# ============================================================
# REGISTERED DEVICES
# ============================================================

def test_admin_can_retrieve_registered_devices(monkeypatch):

    import backend.app as app_module

    expected_devices = [
        {
            "device_id": "device-001",
            "device_name": "Test-PC",
            "status": "ACTIVE",
        }
    ]

    monkeypatch.setattr(
        app_module,
        "get_all_devices",
        lambda: expected_devices,
    )

    client = authenticated_client()

    response = client.get("/api/devices")

    assert response.status_code == 200

    assert response.get_json() == expected_devices


# ============================================================
# LATEST REPORTS - ALL DEVICES
# ============================================================

def test_admin_can_retrieve_latest_reports_for_all_devices(monkeypatch):

    import backend.app as app_module
    import backend.database as database

    expected_reports = [
        {
            "report_id": "report-001",
            "device_id": "device-001",
            "timestamp": "2026-12-07T10:00:00+00:00",
        },
        {
            "report_id": "report-002",
            "device_id": "device-002",
            "timestamp": "2026-12-07T10:01:00+00:00",
        },
    ]

    def mock_get_connections(report_id):

        return [
            {
                "remote_ip": "8.8.8.8",
                "remote_port": 443,
            }
        ]

    monkeypatch.setattr(
        app_module,
        "get_latest_device_reports",
        lambda: expected_reports,
    )

    monkeypatch.setattr(
        database,
        "get_connections_for_report",
        mock_get_connections,
    )

    client = authenticated_client()

    response = client.get(
        "/api/admin/latest-reports"
    )

    assert response.status_code == 200

    data = response.get_json()

    assert len(data["reports"]) == 2

    assert data["reports"][0]["report_id"] == "report-001"

    assert data["reports"][1]["report_id"] == "report-002"

    assert len(data["reports"][0]["connections"]) == 1

    assert len(data["reports"][1]["connections"]) == 1


# ============================================================
# LATEST REPORTS - INDIVIDUAL DEVICE
# ============================================================

def test_admin_can_retrieve_individual_device_report(monkeypatch):

    import backend.app as app_module

    device_id = "8571aecd-8293-4dd8-a234-06e2d5566a8f"

    expected_snapshot = {
        "report_id": "report-001",
        "device_id": device_id,
        "connections": [
            {
                "remote_ip": "8.8.8.8",
                "remote_port": 443,
            }
        ],
    }

    monkeypatch.setattr(
        app_module,
        "get_latest_device_snapshot",
        lambda requested_id: expected_snapshot
        if requested_id == device_id
        else None,
    )

    client = authenticated_client()

    response = client.get(
        f"/api/admin/latest-reports?device_id={device_id}"
    )

    assert response.status_code == 200

    data = response.get_json()

    assert len(data["reports"]) == 1

    assert data["reports"][0]["device_id"] == device_id


# ============================================================
# DEVICE CONNECTIONS
# ============================================================

def test_admin_can_retrieve_device_connections(monkeypatch):

    import backend.app as app_module

    device_id = "8571aecd-8293-4dd8-a234-06e2d5566a8f"

    expected_connections = [
        {
            "remote_ip": "8.8.8.8",
            "remote_port": 443,
        }
    ]

    recorded = {}

    def mock_get_connections(device_id=None):

        recorded["device_id"] = device_id

        return expected_connections

    monkeypatch.setattr(
        app_module,
        "get_all_connections",
        mock_get_connections,
    )

    client = authenticated_client()

    response = client.get(
        f"/api/admin/connections?device_id={device_id}"
    )

    assert response.status_code == 200

    assert response.get_json() == expected_connections

    assert recorded["device_id"] == device_id


# ============================================================
# DEVICE HISTORY
# ============================================================

def test_admin_can_retrieve_device_history(monkeypatch):

    import backend.app as app_module

    device_id = "8571aecd-8293-4dd8-a234-06e2d5566a8f"

    expected_history = [
        {
            "remote_ip": "8.8.8.8",
            "remote_port": 443,
        }
    ]

    recorded = {}

    def mock_get_history(device_id=None):

        recorded["device_id"] = device_id

        return expected_history

    monkeypatch.setattr(
        app_module,
        "get_connection_history",
        mock_get_history,
    )

    client = authenticated_client()

    response = client.get(
        f"/api/admin/history?device_id={device_id}"
    )

    assert response.status_code == 200

    assert response.get_json() == expected_history

    assert recorded["device_id"] == device_id


# ============================================================
# DEVICE SECURITY EVENTS
# ============================================================

def test_admin_can_retrieve_device_security_events(monkeypatch):

    import backend.app as app_module

    device_id = "8571aecd-8293-4dd8-a234-06e2d5566a8f"

    expected_events = [
        {
            "event_type": "UNUSUAL_CONNECTION",
            "device_id": device_id,
        }
    ]

    recorded = {}

    def mock_get_events(device_id=None):

        recorded["device_id"] = device_id

        return expected_events

    monkeypatch.setattr(
        app_module,
        "get_all_security_events",
        mock_get_events,
    )

    client = authenticated_client()

    response = client.get(
        f"/api/admin/security-events?device_id={device_id}"
    )

    assert response.status_code == 200

    assert response.get_json() == expected_events

    assert recorded["device_id"] == device_id


# ============================================================
# INVALID DEVICE ID VALIDATION
# ============================================================

@pytest.mark.parametrize(
    "endpoint",
    [
        "/api/admin/latest-reports",
        "/api/admin/connections",
        "/api/admin/history",
        "/api/admin/security-events",
    ],
)
def test_admin_endpoints_reject_invalid_device_id(endpoint):

    client = authenticated_client()

    response = client.get(
        f"{endpoint}?device_id=invalid-device-id"
    )

    assert response.status_code == 400

    assert "error" in response.get_json()


# ============================================================
# REAL DATABASE - MULTI-DEVICE ISOLATION
# ============================================================

@pytest.fixture
def isolated_admin_database(monkeypatch, tmp_path):

    from backend import database

    test_database_path = tmp_path / "test_admin_netwatch.db"

    monkeypatch.setattr(
        database,
        "DATABASE_PATH",
        str(test_database_path),
    )

    database.initialize_database()

    return database


def test_admin_latest_reports_keep_device_connections_isolated(
    isolated_admin_database,
):

    db = isolated_admin_database

    # --------------------------------------------------------
    # Register two independent devices.
    # --------------------------------------------------------

    device_a = db.register_device("Isolation-PC-A")

    device_b = db.register_device("Isolation-PC-B")

    device_a_id = device_a["device_id"]

    device_b_id = device_b["device_id"]

    assert device_a_id != device_b_id

    # --------------------------------------------------------
    # Device A submits its own connection.
    # --------------------------------------------------------

    db.record_device_report(
        device_a_id,
        [
            {
                "timestamp": "2026-12-07T10:00:00+00:00",
                "remote_ip": "8.8.8.8",
                "remote_port": 443,
                "protocol": "TCP",
            }
        ],
    )

    # --------------------------------------------------------
    # Device B submits a different connection.
    # --------------------------------------------------------

    db.record_device_report(
        device_b_id,
        [
            {
                "timestamp": "2026-12-07T10:01:00+00:00",
                "remote_ip": "1.1.1.1",
                "remote_port": 443,
                "protocol": "TCP",
            }
        ],
    )

    # --------------------------------------------------------
    # Retrieve reports through the actual administrator API.
    # --------------------------------------------------------

    client = authenticated_client()

    response = client.get("/api/admin/latest-reports")

    assert response.status_code == 200

    data = response.get_json()

    reports = data["reports"]

    assert len(reports) == 2

    # --------------------------------------------------------
    # Separate reports by device identity.
    # --------------------------------------------------------

    reports_by_device = {
        report["device_id"]: report
        for report in reports
    }

    assert device_a_id in reports_by_device

    assert device_b_id in reports_by_device

    # --------------------------------------------------------
    # Verify each device receives only its own connections.
    # --------------------------------------------------------

    device_a_connections = reports_by_device[
        device_a_id
    ]["connections"]

    device_b_connections = reports_by_device[
        device_b_id
    ]["connections"]

    assert len(device_a_connections) == 1

    assert len(device_b_connections) == 1

    assert device_a_connections[0]["remote_ip"] == "8.8.8.8"

    assert device_b_connections[0]["remote_ip"] == "1.1.1.1"

    # --------------------------------------------------------
    # Explicitly reject cross-device connection leakage.
    # --------------------------------------------------------

    device_a_ips = {
        connection["remote_ip"]
        for connection in device_a_connections
    }

    device_b_ips = {
        connection["remote_ip"]
        for connection in device_b_connections
    }

    assert "1.1.1.1" not in device_a_ips

    assert "8.8.8.8" not in device_b_ips

    assert device_a_ips.isdisjoint(device_b_ips)