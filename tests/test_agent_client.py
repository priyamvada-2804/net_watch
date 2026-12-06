import pytest
import requests

from agent.client import NetWatchClient


class FakeResponse:

    def __init__(self, data=None):
        self.data = data or {}

    def raise_for_status(self):
        pass

    def json(self):
        return self.data


def test_client_initialization():

    client = NetWatchClient(
        "http://127.0.0.1:5000/"
    )

    assert client.server_url == "http://127.0.0.1:5000"
    assert client.device_token is None


def test_save_token(monkeypatch):

    saved = {}

    def fake_save(service, username, password):
        saved["service"] = service
        saved["username"] = username
        saved["password"] = password

    monkeypatch.setattr(
        "agent.client.keyring.set_password",
        fake_save
    )

    client = NetWatchClient(
        "http://localhost:5000",
        device_name="TEST_DEVICE",
        device_token="test-token"
    )

    client.save_token()

    assert saved["service"] == "NetWatch"
    assert saved["username"] == "TEST_DEVICE"
    assert saved["password"] == "test-token"


def test_save_token_missing_credentials():

    client = NetWatchClient(
        "http://localhost:5000"
    )

    with pytest.raises(RuntimeError):
        client.save_token()


def test_load_token(monkeypatch):

    monkeypatch.setattr(
        "agent.client.keyring.get_password",
        lambda service, username: "saved-token"
    )

    client = NetWatchClient(
        "http://localhost:5000",
        device_name="TEST_DEVICE"
    )

    assert client.load_token() == "saved-token"
    assert client.device_token == "saved-token"


def test_load_token_missing(monkeypatch):

    monkeypatch.setattr(
        "agent.client.keyring.get_password",
        lambda service, username: None
    )

    client = NetWatchClient(
        "http://localhost:5000",
        device_name="TEST_DEVICE"
    )

    with pytest.raises(RuntimeError):
        client.load_token()


def test_register_success(monkeypatch):

    response_data = {
        "device": {
            "device_name": "TEST_DEVICE",
            "device_token": "test-token"
        }
    }

    client = NetWatchClient(
        "http://localhost:5000"
    )

    monkeypatch.setattr(
        client.session,
        "post",
        lambda *args, **kwargs: FakeResponse(response_data)
    )

    saved = {}

    monkeypatch.setattr(
        client,
        "save_token",
        lambda: saved.update({"saved": True})
    )

    result = client.register(
        "TEST_DEVICE",
        "enrollment-secret"
    )

    assert result == response_data
    assert client.device_name == "TEST_DEVICE"
    assert client.device_token == "test-token"
    assert saved["saved"] is True


def test_register_http_error(monkeypatch):

    client = NetWatchClient(
        "http://localhost:5000"
    )

    def raise_error(*args, **kwargs):
        raise requests.ConnectionError("Server unavailable")

    monkeypatch.setattr(
        client.session,
        "post",
        raise_error
    )

    with pytest.raises(RuntimeError, match="Device registration failed"):
        client.register("TEST_DEVICE", "secret")


def test_register_invalid_response(monkeypatch):

    client = NetWatchClient(
        "http://localhost:5000"
    )

    monkeypatch.setattr(
        client.session,
        "post",
        lambda *args, **kwargs: FakeResponse({})
    )

    with pytest.raises(RuntimeError, match="Invalid registration response"):
        client.register("TEST_DEVICE", "secret")


def test_authenticate_success(monkeypatch):

    client = NetWatchClient(
        "http://localhost:5000",
        device_name="TEST_DEVICE",
        device_token="test-token"
    )

    response_data = {
        "device": {
            "device_name": "TEST_DEVICE"
        }
    }

    monkeypatch.setattr(
        client.session,
        "get",
        lambda *args, **kwargs: FakeResponse(response_data)
    )

    assert client.authenticate() == response_data


def test_authenticate_loads_saved_token(monkeypatch):

    client = NetWatchClient(
        "http://localhost:5000",
        device_name="TEST_DEVICE"
    )

    monkeypatch.setattr(
        client,
        "load_token",
        lambda: setattr(client, "device_token", "saved-token")
    )

    monkeypatch.setattr(
        client.session,
        "get",
        lambda *args, **kwargs: FakeResponse({"device": {}})
    )

    result = client.authenticate()

    assert client.device_token == "saved-token"
    assert "device" in result


def test_authenticate_http_error(monkeypatch):

    client = NetWatchClient(
        "http://localhost:5000",
        device_token="test-token"
    )

    def raise_error(*args, **kwargs):
        raise requests.ConnectionError("Connection failed")

    monkeypatch.setattr(
        client.session,
        "get",
        raise_error
    )

    with pytest.raises(RuntimeError, match="Device authentication failed"):
        client.authenticate()


def test_submit_connections_success(monkeypatch):

    client = NetWatchClient(
        "http://localhost:5000",
        device_token="test-token"
    )

    connections = [
        {"remote_ip": "8.8.8.8", "remote_port": 443}
    ]

    response_data = {
        "success": True,
        "received_connections": 1
    }

    monkeypatch.setattr(
        client.session,
        "post",
        lambda *args, **kwargs: FakeResponse(response_data)
    )

    result = client.submit_connections(connections)

    assert result["success"] is True
    assert result["received_connections"] == 1


def test_submit_connections_http_error(monkeypatch):

    client = NetWatchClient(
        "http://localhost:5000",
        device_token="test-token"
    )

    def raise_error(*args, **kwargs):
        raise requests.ConnectionError("Server unavailable")

    monkeypatch.setattr(
        client.session,
        "post",
        raise_error
    )

    with pytest.raises(RuntimeError, match="Connection submission failed"):
        client.submit_connections([])


def test_submit_connections_loads_saved_token(monkeypatch):

    client = NetWatchClient(
        "http://localhost:5000",
        device_name="TEST_DEVICE"
    )

    monkeypatch.setattr(
        client,
        "load_token",
        lambda: setattr(client, "device_token", "saved-token")
    )

    monkeypatch.setattr(
        client.session,
        "post",
        lambda *args, **kwargs: FakeResponse({"success": True})
    )

    result = client.submit_connections([])

    assert client.device_token == "saved-token"
    assert result["success"] is True