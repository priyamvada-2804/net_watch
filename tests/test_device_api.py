
from backend.app import app


# ============================================================
# BASIC DEVICE API AUTHENTICATION TESTS
# ============================================================

def test_agent_connections_rejects_unauthenticated_request():

    app.config["TESTING"] = True

    client = app.test_client()

    response = client.post(
        "/api/agent/connections",
        json={
            "connections": [
                {
                    "remote_ip": "8.8.8.8",
                    "remote_port": 443,
                    "protocol": "TCP",
                }
            ]
        },
    )

    assert response.status_code == 401


# ============================================================
# CONNECTION SUBMISSION TESTS
# ============================================================

def test_authenticated_agent_can_submit_connections(monkeypatch):

    from backend import device_api

    app.config["TESTING"] = True

    recorded = {}

    monkeypatch.setattr(
        device_api,
        "get_authenticated_device",
        lambda: {
            "device_id": "test-device-001",
            "device_name": "Test-PC",
            "status": "ACTIVE",
        },
    )

    monkeypatch.setattr(
        device_api,
        "get_connection_history",
        lambda device_id=None: [],
    )

    def mock_record_connections(connections, device_id=None):

        recorded["connections"] = connections
        recorded["device_id"] = device_id

    monkeypatch.setattr(
        device_api,
        "record_connections",
        mock_record_connections,
    )

    monkeypatch.setattr(
        device_api,
        "update_device_last_seen",
        lambda device_id: True,
    )

    client = app.test_client()

    response = client.post(
        "/api/agent/connections",
        json={
            "connections": [
                {
                    "remote_ip": "8.8.8.8",
                    "remote_port": 443,
                    "protocol": "TCP",
                    "device_id": "fake-device",
                    "risk_score": 999,
                    "traffic_type": "LOCAL",
                }
            ]
        },
    )

    assert response.status_code == 200

    assert recorded["device_id"] == "test-device-001"

    assert len(recorded["connections"]) == 1

    connection = recorded["connections"][0]

    assert connection["traffic_type"] == "EXTERNAL"

    assert connection.get("risk_score") != 999


def test_agent_connections_rejects_invalid_ip(monkeypatch):

    from backend import device_api

    app.config["TESTING"] = True

    monkeypatch.setattr(
        device_api,
        "get_authenticated_device",
        lambda: {
            "device_id": "test-device-001",
            "device_name": "Test-PC",
            "status": "ACTIVE",
        },
    )

    client = app.test_client()

    response = client.post(
        "/api/agent/connections",
        json={
            "connections": [
                {
                    "remote_ip": "not-an-ip-address",
                    "remote_port": 443,
                    "protocol": "TCP",
                }
            ]
        },
    )

    assert response.status_code == 400

    assert "error" in response.get_json()


def test_agent_connections_rejects_more_than_500(monkeypatch):

    from backend import device_api

    app.config["TESTING"] = True

    monkeypatch.setattr(
        device_api,
        "get_authenticated_device",
        lambda: {
            "device_id": "test-device-001",
            "device_name": "Test-PC",
            "status": "ACTIVE",
        },
    )

    client = app.test_client()

    connections = [
        {
            "remote_ip": "8.8.8.8",
            "remote_port": 443,
            "protocol": "TCP",
        }
        for _ in range(501)
    ]

    response = client.post(
        "/api/agent/connections",
        json={"connections": connections},
    )

    assert response.status_code == 400

    assert "error" in response.get_json()


def test_agent_connections_rejects_invalid_port(monkeypatch):

    from backend import device_api

    app.config["TESTING"] = True

    monkeypatch.setattr(
        device_api,
        "get_authenticated_device",
        lambda: {
            "device_id": "test-device-001",
            "device_name": "Test-PC",
            "status": "ACTIVE",
        },
    )

    client = app.test_client()

    response = client.post(
        "/api/agent/connections",
        json={
            "connections": [
                {
                    "remote_ip": "8.8.8.8",
                    "remote_port": 99999,
                    "protocol": "TCP",
                }
            ]
        },
    )

    assert response.status_code == 400

    assert "error" in response.get_json()


def test_agent_connections_rejects_invalid_protocol(monkeypatch):

    from backend import device_api

    app.config["TESTING"] = True

    monkeypatch.setattr(
        device_api,
        "get_authenticated_device",
        lambda: {
            "device_id": "test-device-001",
            "device_name": "Test-PC",
            "status": "ACTIVE",
        },
    )

    client = app.test_client()

    response = client.post(
        "/api/agent/connections",
        json={
            "connections": [
                {
                    "remote_ip": "8.8.8.8",
                    "remote_port": 443,
                    "protocol": "INVALID",
                }
            ]
        },
    )

    assert response.status_code == 400

    assert "error" in response.get_json()


def test_agent_connections_rejects_non_list_connections(monkeypatch):

    from backend import device_api

    app.config["TESTING"] = True

    monkeypatch.setattr(
        device_api,
        "get_authenticated_device",
        lambda: {
            "device_id": "test-device-001",
            "device_name": "Test-PC",
            "status": "ACTIVE",
        },
    )

    client = app.test_client()

    response = client.post(
        "/api/agent/connections",
        json={
            "connections": "invalid-data"
        },
    )

    assert response.status_code == 400

    assert "error" in response.get_json()


def test_agent_connections_rejects_non_json_request(monkeypatch):

    from backend import device_api

    app.config["TESTING"] = True

    monkeypatch.setattr(
        device_api,
        "get_authenticated_device",
        lambda: {
            "device_id": "test-device-001",
            "device_name": "Test-PC",
            "status": "ACTIVE",
        },
    )

    client = app.test_client()

    response = client.post(
        "/api/agent/connections",
        data="this is not JSON",
        content_type="text/plain",
    )

    assert response.status_code == 400

    assert "error" in response.get_json()


def test_agent_connections_rejects_missing_remote_ip(monkeypatch):

    from backend import device_api

    app.config["TESTING"] = True

    monkeypatch.setattr(
        device_api,
        "get_authenticated_device",
        lambda: {
            "device_id": "test-device-001",
            "device_name": "Test-PC",
            "status": "ACTIVE",
        },
    )

    client = app.test_client()

    response = client.post(
        "/api/agent/connections",
        json={
            "connections": [
                {
                    "remote_port": 443,
                    "protocol": "TCP",
                }
            ]
        },
    )

    assert response.status_code == 400

    assert "error" in response.get_json()


def test_agent_connections_accepts_empty_connections(monkeypatch):

    from backend import device_api

    app.config["TESTING"] = True

    recorded = {}

    monkeypatch.setattr(
        device_api,
        "get_authenticated_device",
        lambda: {
            "device_id": "test-device-001",
            "device_name": "Test-PC",
            "status": "ACTIVE",
        },
    )

    monkeypatch.setattr(
        device_api,
        "get_connection_history",
        lambda device_id=None: [],
    )

    def mock_record_connections(connections, device_id=None):

        recorded["connections"] = connections
        recorded["device_id"] = device_id

    monkeypatch.setattr(
        device_api,
        "record_connections",
        mock_record_connections,
    )

    monkeypatch.setattr(
        device_api,
        "update_device_last_seen",
        lambda device_id: True,
    )

    client = app.test_client()

    response = client.post(
        "/api/agent/connections",
        json={"connections": []},
    )

    assert response.status_code == 200

    assert recorded["connections"] == []

    assert recorded["device_id"] == "test-device-001"

    assert response.get_json()["success"] is True


def test_agent_connections_rejects_invalid_local_port(monkeypatch):

    from backend import device_api

    app.config["TESTING"] = True

    monkeypatch.setattr(
        device_api,
        "get_authenticated_device",
        lambda: {
            "device_id": "test-device-001",
            "device_name": "Test-PC",
            "status": "ACTIVE",
        },
    )

    client = app.test_client()

    response = client.post(
        "/api/agent/connections",
        json={
            "connections": [
                {
                    "remote_ip": "8.8.8.8",
                    "remote_port": 443,
                    "local_port": 70000,
                    "protocol": "TCP",
                }
            ]
        },
    )

    assert response.status_code == 400

    assert "error" in response.get_json()


# ============================================================
# DEVICE-SPECIFIC HISTORY TESTS
# ============================================================

def test_connection_history_uses_authenticated_device_id(monkeypatch):

    from backend import device_api

    app.config["TESTING"] = True

    requested = {}

    monkeypatch.setattr(
        device_api,
        "get_authenticated_device",
        lambda: {
            "device_id": "device-A",
            "device_name": "Computer-A",
            "status": "ACTIVE",
        },
    )

    def mock_get_history(device_id=None):

        requested["device_id"] = device_id

        return []

    monkeypatch.setattr(
        device_api,
        "get_connection_history",
        mock_get_history,
    )

    monkeypatch.setattr(
        device_api,
        "record_connections",
        lambda connections, device_id=None: None,
    )

    monkeypatch.setattr(
        device_api,
        "update_device_last_seen",
        lambda device_id: True,
    )

    client = app.test_client()

    response = client.post(
        "/api/agent/connections",
        json={"connections": []},
    )

    assert response.status_code == 200

    assert requested["device_id"] == "device-A"


def test_agent_submission_updates_device_last_seen(monkeypatch):

    from backend import device_api

    app.config["TESTING"] = True

    updated = {}

    monkeypatch.setattr(
        device_api,
        "get_authenticated_device",
        lambda: {
            "device_id": "device-A",
            "device_name": "Computer-A",
            "status": "ACTIVE",
        },
    )

    monkeypatch.setattr(
        device_api,
        "get_connection_history",
        lambda device_id=None: [],
    )

    monkeypatch.setattr(
        device_api,
        "record_connections",
        lambda connections, device_id=None: None,
    )

    def mock_update_last_seen(device_id):

        updated["device_id"] = device_id

        return True

    monkeypatch.setattr(
        device_api,
        "update_device_last_seen",
        mock_update_last_seen,
    )

    client = app.test_client()

    response = client.post(
        "/api/agent/connections",
        json={"connections": []},
    )

    assert response.status_code == 200

    assert updated["device_id"] == "device-A"


# ============================================================
# SECURITY EVENT TESTS
# ============================================================

def test_security_event_uses_authenticated_device_id(monkeypatch):

    from backend import device_api

    app.config["TESTING"] = True

    recorded_events = []

    monkeypatch.setattr(
        device_api,
        "get_authenticated_device",
        lambda: {
            "device_id": "device-A",
            "device_name": "Computer-A",
            "status": "ACTIVE",
        },
    )

    monkeypatch.setattr(
        device_api,
        "get_connection_history",
        lambda device_id=None: [],
    )

    monkeypatch.setattr(
        device_api,
        "record_connections",
        lambda connections, device_id=None: None,
    )

    monkeypatch.setattr(
        device_api,
        "update_device_last_seen",
        lambda device_id: True,
    )

    def mock_create_security_event(connection, device_id=None):

        recorded_events.append({
            "connection": connection,
            "device_id": device_id,
        })

    monkeypatch.setattr(
        device_api,
        "create_security_event",
        mock_create_security_event,
    )

    monkeypatch.setattr(
        device_api,
        "calculate_risk",
        lambda connection, connections=None: {
            "score": 70,
            "risk_level": "HIGH",
            "reasons": ["Test suspicious connection"],
        },
    )

    client = app.test_client()

    response = client.post(
        "/api/agent/connections",
        json={
            "connections": [
                {
                    "remote_ip": "8.8.8.8",
                    "remote_port": 7500,
                    "protocol": "TCP",
                }
            ]
        },
    )

    assert response.status_code == 200

    assert len(recorded_events) == 1

    assert recorded_events[0]["device_id"] == "device-A"


def test_low_risk_connection_does_not_create_security_event(monkeypatch):

    from backend import device_api

    app.config["TESTING"] = True

    recorded_events = []

    monkeypatch.setattr(
        device_api,
        "get_authenticated_device",
        lambda: {
            "device_id": "device-A",
            "device_name": "Computer-A",
            "status": "ACTIVE",
        },
    )

    monkeypatch.setattr(
        device_api,
        "get_connection_history",
        lambda device_id=None: [],
    )

    monkeypatch.setattr(
        device_api,
        "record_connections",
        lambda connections, device_id=None: None,
    )

    monkeypatch.setattr(
        device_api,
        "update_device_last_seen",
        lambda device_id: True,
    )

    monkeypatch.setattr(
        device_api,
        "create_security_event",
        lambda connection, device_id=None: recorded_events.append(connection),
    )

    monkeypatch.setattr(
        device_api,
        "calculate_risk",
        lambda connection, connections=None: {
            "score": 0,
            "risk_level": "NORMAL",
            "reasons": [],
        },
    )

    client = app.test_client()

    response = client.post(
        "/api/agent/connections",
        json={
            "connections": [
                {
                    "remote_ip": "8.8.8.8",
                    "remote_port": 443,
                    "protocol": "TCP",
                }
            ]
        },
    )

    assert response.status_code == 200

    assert len(recorded_events) == 0


# ============================================================
# DEVICE IDENTITY TESTS
# ============================================================

def test_agent_me_rejects_unauthenticated_request(monkeypatch):

    from backend import device_api

    app.config["TESTING"] = True

    monkeypatch.setattr(
        device_api,
        "get_authenticated_device",
        lambda: None,
    )

    client = app.test_client()

    response = client.get(
        "/api/agent/me"
    )

    assert response.status_code == 401


# ============================================================
# DEVICE REGISTRATION TESTS
# ============================================================

def test_device_registration_rejects_missing_enrollment_secret(
    monkeypatch,
):

    monkeypatch.delenv(
        "NETWATCH_ENROLLMENT_SECRET",
        raising=False,
    )

    client = app.test_client()

    response = client.post(
        "/api/agent/register",
        json={
            "device_name": "Test-PC"
        },
    )

    assert response.status_code == 503


def test_device_registration_rejects_invalid_enrollment_secret(
    monkeypatch,
):

    monkeypatch.setenv(
        "NETWATCH_ENROLLMENT_SECRET",
        "correct-secret",
    )

    client = app.test_client()

    response = client.post(
        "/api/agent/register",
        headers={
            "X-NetWatch-Enrollment-Secret": "wrong-secret"
        },
        json={
            "device_name": "Test-PC"
        },
    )

    assert response.status_code == 401


def test_device_registration_succeeds_with_valid_secret(
    monkeypatch,
):

    from backend import device_api

    monkeypatch.setenv(
        "NETWATCH_ENROLLMENT_SECRET",
        "correct-secret",
    )

    registered = {}

    def mock_register_device(device_name):

        registered["device_name"] = device_name

        return {
            "device_id": "test-device-001",
            "device_name": device_name,
            "token": "test-device-token",
            "status": "ACTIVE",
        }

    monkeypatch.setattr(
        device_api,
        "register_device",
        mock_register_device,
    )

    client = app.test_client()

    response = client.post(
        "/api/agent/register",
        headers={
            "X-NetWatch-Enrollment-Secret": "correct-secret"
        },
        json={
            "device_name": "  Test-PC  "
        },
    )

    assert response.status_code == 201

    assert response.get_json()["success"] is True

    assert registered["device_name"] == "Test-PC"


def test_device_registration_rejects_invalid_device_name(
    monkeypatch,
):

    monkeypatch.setenv(
        "NETWATCH_ENROLLMENT_SECRET",
        "correct-secret",
    )

    client = app.test_client()

    response = client.post(
        "/api/agent/register",
        headers={
            "X-NetWatch-Enrollment-Secret": "correct-secret"
        },
        json={
            "device_name": "   "
        },
    )

    assert response.status_code == 400


# ============================================================
# DEVICE TOKEN AUTHENTICATION TESTS
# ============================================================

def test_device_authentication_accepts_valid_bearer_token(
    monkeypatch,
):

    from backend import device_api

    authenticated = {}

    def mock_authenticate_device(token):

        authenticated["token"] = token

        return {
            "device_id": "test-device-001",
            "device_name": "Test-PC",
            "status": "ACTIVE",
        }

    monkeypatch.setattr(
        device_api,
        "authenticate_device",
        mock_authenticate_device,
    )

    # Mock last-seen update to avoid database access.
    monkeypatch.setattr(
        device_api,
        "update_device_last_seen",
        lambda device_id: True,
    )

    client = app.test_client()

    response = client.get(
        "/api/agent/me",
        headers={
            "Authorization": "Bearer test-device-token"
        },
    )

    assert response.status_code == 200

    assert response.get_json()["authenticated"] is True

    assert authenticated["token"] == "test-device-token"


def test_device_authentication_rejects_inactive_device(
    monkeypatch,
):

    from backend import device_api

    monkeypatch.setattr(
        device_api,
        "authenticate_device",
        lambda token: {
            "device_id": "test-device-001",
            "device_name": "Test-PC",
            "status": "REVOKED",
        },
    )

    client = app.test_client()

    response = client.get(
        "/api/agent/me",
        headers={
            "Authorization": "Bearer revoked-token"
        },
    )

    assert response.status_code == 401


# ============================================================
# DEVICE ACTIVITY TESTS
# ============================================================

def test_device_identity_updates_last_seen(monkeypatch):

    from backend import device_api

    updated = {}

    monkeypatch.setattr(
        device_api,
        "get_authenticated_device",
        lambda: {
            "device_id": "test-device-001",
            "device_name": "Test-PC",
            "status": "ACTIVE",
        },
    )

    def mock_update_last_seen(device_id):

        updated["device_id"] = device_id

        return True

    monkeypatch.setattr(
        device_api,
        "update_device_last_seen",
        mock_update_last_seen,
    )

    client = app.test_client()

    response = client.get(
        "/api/agent/me"
    )

    assert response.status_code == 200

    assert updated["device_id"] == "test-device-001"


def test_device_identity_rejects_device_that_becomes_inactive(
    monkeypatch,
):

    from backend import device_api

    monkeypatch.setattr(
        device_api,
        "get_authenticated_device",
        lambda: {
            "device_id": "test-device-001",
            "device_name": "Test-PC",
            "status": "ACTIVE",
        },
    )

    monkeypatch.setattr(
        device_api,
        "update_device_last_seen",
        lambda device_id: False,
    )

    client = app.test_client()

    response = client.get(
        "/api/agent/me"
    )

    assert response.status_code == 401

# ============================================================
# DEVICE REPORT RESPONSE TEST
# ============================================================

def test_agent_submission_returns_report_information(monkeypatch):

    from backend import device_api

    app.config["TESTING"] = True

    recorded = {}

    monkeypatch.setattr(
        device_api,
        "get_authenticated_device",
        lambda: {
            "device_id": "test-device-001",
            "device_name": "Test-PC",
            "status": "ACTIVE",
        },
    )

    def mock_record_connections(connections, device_id=None):
        recorded["device_id"] = device_id

        return {
            "report_id": "test-report-001",
            "received_connections": len(connections),
            "stored_connections": 1,
        }

    monkeypatch.setattr(
        device_api,
        "record_connections",
        mock_record_connections,
    )

    monkeypatch.setattr(
        device_api,
        "update_device_last_seen",
        lambda device_id: True,
    )

    client = app.test_client()

    response = client.post(
        "/api/agent/connections",
        json={
            "connections": [
                {
                    "remote_ip": "8.8.8.8",
                    "remote_port": 443,
                    "protocol": "TCP",
                }
            ]
        },
    )

    assert response.status_code == 200

    data = response.get_json()

    assert data["success"] is True
    assert data["report_id"] == "test-report-001"
    assert data["received_connections"] == 1
    assert data["stored_connections"] == 1

    assert recorded["device_id"] == "test-device-001"


def test_agent_submission_returns_500_when_database_fails(monkeypatch):

    from backend import device_api
    import sqlite3

    app.config["TESTING"] = True

    monkeypatch.setattr(
        device_api,
        "get_authenticated_device",
        lambda: {
            "device_id": "test-device-001",
            "device_name": "Test-PC",
            "status": "ACTIVE",
        },
    )

    monkeypatch.setattr(
        device_api,
        "get_connection_history",
        lambda device_id=None: [],
    )

    def mock_record_connections(connections, device_id=None):
        raise sqlite3.OperationalError(
            "Simulated database failure"
        )

    monkeypatch.setattr(
        device_api,
        "record_connections",
        mock_record_connections,
    )

    client = app.test_client()

    response = client.post(
        "/api/agent/connections",
        json={
            "connections": [
                {
                    "remote_ip": "8.8.8.8",
                    "remote_port": 443,
                    "protocol": "TCP",
                }
            ]
        },
    )

    assert response.status_code == 500

    data = response.get_json()

    assert data["success"] is False
    assert "error" in data
