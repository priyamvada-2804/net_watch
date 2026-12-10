import pytest
import requests

from agent.client import NetWatchClient


# =========================================================
# TEST HELPERS
# =========================================================

class FakeResponse:

    def __init__(self, data=None, status_code=200):
        self.data = data
        self.status_code = status_code

    def raise_for_status(self):

        if self.status_code >= 400:

            response = requests.Response()
            response.status_code = self.status_code

            raise requests.HTTPError(
                f"{self.status_code} HTTP Error",
                response=response
            )

    def json(self):
        return self.data


# =========================================================
# INITIALIZATION TESTS
# =========================================================

def test_client_initialization():

    client = NetWatchClient(
        "http://127.0.0.1:5000/"
    )

    assert client.server_url == "http://127.0.0.1:5000"
    assert client.device_name is None
    assert client.device_token is None

    client.close()


def test_client_accepts_https_server():

    client = NetWatchClient(
        "https://192.168.1.100:5000"
    )

    assert client.server_url == "https://192.168.1.100:5000"

    client.close()


def test_client_rejects_empty_server_url():

    with pytest.raises(ValueError):
        NetWatchClient("")


def test_client_rejects_invalid_server_url():

    with pytest.raises(ValueError):
        NetWatchClient("invalid-url")


def test_client_rejects_remote_http():

    with pytest.raises(ValueError):
        NetWatchClient(
            "http://192.168.1.100:5000"
        )


def test_client_rejects_url_with_credentials():

    with pytest.raises(ValueError):
        NetWatchClient(
            "https://user:password@example.com"
        )


def test_client_rejects_url_with_query():

    with pytest.raises(ValueError):
        NetWatchClient(
            "https://example.com?token=123"
        )


def test_client_rejects_url_with_path():

    with pytest.raises(ValueError):
        NetWatchClient(
            "https://192.168.1.100/netwatch"
        )


def test_client_rejects_invalid_port():

    with pytest.raises(ValueError):
        NetWatchClient(
            "https://example.com:99999"
        )


# =========================================================
# TOKEN STORAGE TESTS
# =========================================================

def test_save_token(monkeypatch):

    saved = {}

    def fake_set_password(service, username, password):

        saved["service"] = service
        saved["username"] = username
        saved["password"] = password

    monkeypatch.setattr(
        "agent.client.keyring.set_password",
        fake_set_password
    )

    client = NetWatchClient(
        "http://127.0.0.1:5000",
        device_name="TEST",
        device_token="secret-token"
    )

    client.save_token()

    assert saved["service"] == "NetWatch"
    assert saved["username"] == "TEST"
    assert saved["password"] == "secret-token"

    client.close()


def test_save_token_missing_credentials():

    client = NetWatchClient(
        "http://127.0.0.1:5000"
    )

    with pytest.raises(RuntimeError):
        client.save_token()

    client.close()


def test_load_token(monkeypatch):

    monkeypatch.setattr(
        "agent.client.keyring.get_password",
        lambda service, username: "secret-token"
    )

    client = NetWatchClient(
        "http://127.0.0.1:5000",
        device_name="TEST"
    )

    token = client.load_token()

    assert token == "secret-token"
    assert client.device_token == "secret-token"

    client.close()


def test_load_token_missing():

    client = NetWatchClient(
        "http://127.0.0.1:5000",
        device_name="TEST"
    )

    with pytest.raises(RuntimeError):
        client.load_token()

    client.close()


def test_load_token_handles_keyring_error(monkeypatch):

    def raise_error(service, username):
        raise Exception("Keyring unavailable")

    monkeypatch.setattr(
        "agent.client.keyring.get_password",
        raise_error
    )

    client = NetWatchClient(
        "http://127.0.0.1:5000",
        device_name="TEST"
    )

    with pytest.raises(RuntimeError):
        client.load_token()

    client.close()


def test_save_token_handles_keyring_error(monkeypatch):

    def raise_error(service, username, password):
        raise Exception("Keyring unavailable")

    monkeypatch.setattr(
        "agent.client.keyring.set_password",
        raise_error
    )

    client = NetWatchClient(
        "http://127.0.0.1:5000",
        device_name="TEST",
        device_token="secret-token"
    )

    with pytest.raises(RuntimeError):
        client.save_token()

    client.close()


# =========================================================
# DEVICE REGISTRATION TESTS
# =========================================================

def test_register_success(monkeypatch):

    client = NetWatchClient(
        "http://127.0.0.1:5000"
    )

    monkeypatch.setattr(
        client.session,
        "post",
        lambda *args, **kwargs: FakeResponse({
            "device": {
                "device_name": "TEST",
                "device_token": "secret-token"
            }
        })
    )

    monkeypatch.setattr(
        client,
        "save_token",
        lambda: None
    )

    result = client.register(
        "TEST",
        "enrollment-secret"
    )

    assert result["device"]["device_name"] == "TEST"
    assert client.device_name == "TEST"
    assert client.device_token == "secret-token"

    client.close()


def test_register_http_error(monkeypatch):

    client = NetWatchClient(
        "http://127.0.0.1:5000"
    )

    monkeypatch.setattr(
        client.session,
        "post",
        lambda *args, **kwargs: FakeResponse(
            status_code=401
        )
    )

    with pytest.raises(RuntimeError):
        client.register(
            "TEST",
            "enrollment-secret"
        )

    client.close()


def test_register_invalid_response(monkeypatch):

    client = NetWatchClient(
        "http://127.0.0.1:5000"
    )

    monkeypatch.setattr(
        client.session,
        "post",
        lambda *args, **kwargs: FakeResponse([])
    )

    with pytest.raises(RuntimeError):
        client.register(
            "TEST",
            "enrollment-secret"
        )

    client.close()


def test_register_rejects_missing_device_token(monkeypatch):

    client = NetWatchClient(
        "http://127.0.0.1:5000"
    )

    monkeypatch.setattr(
        client.session,
        "post",
        lambda *args, **kwargs: FakeResponse({
            "device": {
                "device_name": "TEST"
            }
        })
    )

    with pytest.raises(RuntimeError):
        client.register(
            "TEST",
            "enrollment-secret"
        )

    client.close()


def test_register_rejects_invalid_device_name():

    client = NetWatchClient(
        "http://127.0.0.1:5000"
    )

    with pytest.raises(RuntimeError):
        client.register(
            " ",
            "enrollment-secret"
        )

    client.close()


def test_register_rejects_mismatched_device_name(monkeypatch):

    client = NetWatchClient(
        "http://127.0.0.1:5000"
    )

    monkeypatch.setattr(
        client.session,
        "post",
        lambda *args, **kwargs: FakeResponse({
            "device": {
                "device_name": "OTHER",
                "device_token": "secret-token"
            }
        })
    )

    with pytest.raises(RuntimeError):
        client.register(
            "TEST",
            "enrollment-secret"
        )

    client.close()


# =========================================================
# DEVICE AUTHENTICATION TESTS
# =========================================================

def test_authenticate_success(monkeypatch):

    client = NetWatchClient(
        "http://127.0.0.1:5000",
        device_name="TEST",
        device_token="secret-token"
    )

    monkeypatch.setattr(
        client.session,
        "get",
        lambda *args, **kwargs: FakeResponse({
            "device": {
                "device_name": "TEST"
            }
        })
    )

    result = client.authenticate()

    assert result["device"]["device_name"] == "TEST"

    client.close()


def test_authenticate_loads_saved_token(monkeypatch):

    client = NetWatchClient(
        "http://127.0.0.1:5000",
        device_name="TEST"
    )

    monkeypatch.setattr(
        client,
        "load_token",
        lambda: setattr(
            client,
            "device_token",
            "secret-token"
        )
    )

    monkeypatch.setattr(
        client.session,
        "get",
        lambda *args, **kwargs: FakeResponse({
            "device": {
                "device_name": "TEST"
            }
        })
    )

    result = client.authenticate()

    assert result["device"]["device_name"] == "TEST"
    assert client.device_token == "secret-token"

    client.close()


def test_authenticate_http_error(monkeypatch):

    client = NetWatchClient(
        "http://127.0.0.1:5000",
        device_name="TEST",
        device_token="secret-token"
    )

    monkeypatch.setattr(
        client.session,
        "get",
        lambda *args, **kwargs: FakeResponse(
            status_code=401
        )
    )

    with pytest.raises(RuntimeError):
        client.authenticate()

    client.close()


def test_authenticate_invalid_json(monkeypatch):

    client = NetWatchClient(
        "http://127.0.0.1:5000",
        device_name="TEST",
        device_token="secret-token"
    )

    class InvalidResponse:

        def raise_for_status(self):
            pass

        def json(self):
            raise ValueError("Invalid JSON")

    monkeypatch.setattr(
        client.session,
        "get",
        lambda *args, **kwargs: InvalidResponse()
    )

    with pytest.raises(RuntimeError):
        client.authenticate()

    client.close()


def test_authenticate_rejects_missing_device_name(monkeypatch):

    client = NetWatchClient(
        "http://127.0.0.1:5000",
        device_name="TEST",
        device_token="secret-token"
    )

    monkeypatch.setattr(
        client.session,
        "get",
        lambda *args, **kwargs: FakeResponse({
            "device": {}
        })
    )

    with pytest.raises(RuntimeError):
        client.authenticate()

    client.close()


def test_authenticate_rejects_mismatched_device_name(monkeypatch):

    client = NetWatchClient(
        "http://127.0.0.1:5000",
        device_name="TEST",
        device_token="secret-token"
    )

    monkeypatch.setattr(
        client.session,
        "get",
        lambda *args, **kwargs: FakeResponse({
            "device": {
                "device_name": "OTHER"
            }
        })
    )

    with pytest.raises(RuntimeError):
        client.authenticate()

    client.close()


# =========================================================
# CONNECTION SUBMISSION TESTS
# =========================================================

def test_submit_connections_success(monkeypatch):

    client = NetWatchClient(
        "http://127.0.0.1:5000",
        device_name="TEST",
        device_token="secret-token"
    )

    monkeypatch.setattr(
        client.session,
        "post",
        lambda *args, **kwargs: FakeResponse({
            "received_connections": 1,
            "stored_connections": 1
        })
    )

    result = client.submit_connections([
        {"remote_ip": "8.8.8.8"}
    ])

    assert result["received_connections"] == 1
    assert result["stored_connections"] == 1

    client.close()


def test_submit_connections_http_error(monkeypatch):

    client = NetWatchClient(
        "http://127.0.0.1:5000",
        device_name="TEST",
        device_token="secret-token"
    )

    monkeypatch.setattr(
        client.session,
        "post",
        lambda *args, **kwargs: FakeResponse(
            status_code=500
        )
    )

    with pytest.raises(RuntimeError):
        client.submit_connections([])

    client.close()


def test_submit_connections_loads_saved_token(monkeypatch):

    client = NetWatchClient(
        "http://127.0.0.1:5000",
        device_name="TEST"
    )

    monkeypatch.setattr(
        client,
        "load_token",
        lambda: setattr(
            client,
            "device_token",
            "secret-token"
        )
    )

    monkeypatch.setattr(
        client.session,
        "post",
        lambda *args, **kwargs: FakeResponse({
            "received_connections": 0,
            "stored_connections": 0
        })
    )

    result = client.submit_connections([])

    assert result["stored_connections"] == 0
    assert client.device_token == "secret-token"

    client.close()


def test_submit_connections_rejects_non_list():

    client = NetWatchClient(
        "http://127.0.0.1:5000",
        device_name="TEST",
        device_token="secret-token"
    )

    with pytest.raises(RuntimeError):
        client.submit_connections({})

    client.close()


def test_submit_connections_preserves_http_error(monkeypatch):

    client = NetWatchClient(
        "http://127.0.0.1:5000",
        device_name="TEST",
        device_token="secret-token"
    )

    def raise_http_error(*args, **kwargs):

        raise requests.ConnectionError(
            "Connection failed"
        )

    monkeypatch.setattr(
        client.session,
        "post",
        raise_http_error
    )

    with pytest.raises(RuntimeError) as error:
        client.submit_connections([])

    assert isinstance(
        error.value.__cause__,
        requests.ConnectionError
    )

    client.close()


# =========================================================
# SESSION MANAGEMENT TESTS
# =========================================================

def test_client_close(monkeypatch):

    client = NetWatchClient(
        "http://127.0.0.1:5000"
    )

    closed = []

    monkeypatch.setattr(
        client.session,
        "close",
        lambda: closed.append(True)
    )

    client.close()

    assert closed == [True]


def test_client_context_manager(monkeypatch):

    client = NetWatchClient(
        "http://127.0.0.1:5000"
    )

    closed = []

    monkeypatch.setattr(
        client.session,
        "close",
        lambda: closed.append(True)
    )

    with client:
        pass

    assert closed == [True]
