
from types import SimpleNamespace

import psutil
import pytest
import requests

from agent import monitor
from agent import main


# =========================================================
# TEST HELPERS
# =========================================================

def make_connection(
    local_ip="192.168.1.10",
    local_port=50000,
    remote_ip="8.8.8.8",
    remote_port=443,
    status="ESTABLISHED",
    pid=1234,
    conn_type=1,
):
    return SimpleNamespace(
        laddr=SimpleNamespace(
            ip=local_ip,
            port=local_port
        ),
        raddr=SimpleNamespace(
            ip=remote_ip,
            port=remote_port
        ),
        status=status,
        pid=pid,
        type=conn_type,
    )


def make_http_error(status_code):

    response = requests.Response()
    response.status_code = status_code

    return requests.HTTPError(
        f"{status_code} HTTP Error",
        response=response
    )


# =========================================================
# PROCESS INFORMATION TESTS
# =========================================================

def test_get_process_information_without_pid():

    result = monitor.get_process_information(None)

    assert result == (None, None)


def test_get_process_information_success(monkeypatch):

    class FakeProcess:

        def name(self):
            return "test.exe"

        def exe(self):
            return "C:\\test.exe"

    monkeypatch.setattr(
        monitor.psutil,
        "Process",
        lambda pid: FakeProcess()
    )

    name, path = monitor.get_process_information(1234)

    assert name == "test.exe"
    assert path == "C:\\test.exe"


def test_get_process_information_access_denied(monkeypatch):

    def raise_error(pid):
        raise psutil.AccessDenied(pid)

    monkeypatch.setattr(
        monitor.psutil,
        "Process",
        raise_error
    )

    assert monitor.get_process_information(1234) == (
        None,
        None
    )


# =========================================================
# CONNECTION COLLECTION TESTS
# =========================================================

def test_collect_connections_success(monkeypatch):

    connection = make_connection()

    monkeypatch.setattr(
        monitor.psutil,
        "net_connections",
        lambda kind: [connection]
    )

    monkeypatch.setattr(
        monitor,
        "get_process_information",
        lambda pid: ("test.exe", "C:\\test.exe")
    )

    result = monitor.collect_connections()

    assert len(result) == 1
    assert result[0]["remote_ip"] == "8.8.8.8"
    assert result[0]["remote_port"] == 443
    assert result[0]["protocol"] == "TCP"
    assert result[0]["process_name"] == "test.exe"


def test_collect_connections_removes_duplicates(monkeypatch):

    connection = make_connection()

    monkeypatch.setattr(
        monitor.psutil,
        "net_connections",
        lambda kind: [connection, connection]
    )

    monkeypatch.setattr(
        monitor,
        "get_process_information",
        lambda pid: (None, None)
    )

    result = monitor.collect_connections()

    assert len(result) == 1


def test_collect_connections_ignores_missing_remote_address(
    monkeypatch
):

    connection = make_connection()
    connection.raddr = ()

    monkeypatch.setattr(
        monitor.psutil,
        "net_connections",
        lambda kind: [connection]
    )

    result = monitor.collect_connections()

    assert result == []


def test_collect_connections_handles_access_denied(monkeypatch):

    def raise_error(kind):
        raise psutil.AccessDenied()

    monkeypatch.setattr(
        monitor.psutil,
        "net_connections",
        raise_error
    )

    assert monitor.collect_connections() == []


def test_collect_connections_handles_os_error(monkeypatch):

    def raise_error(kind):
        raise OSError("Network access failed")

    monkeypatch.setattr(
        monitor.psutil,
        "net_connections",
        raise_error
    )

    assert monitor.collect_connections() == []


def test_collect_connections_identifies_udp(monkeypatch):

    connection = make_connection(conn_type=2)

    monkeypatch.setattr(
        monitor.psutil,
        "net_connections",
        lambda kind: [connection]
    )

    monkeypatch.setattr(
        monitor,
        "get_process_information",
        lambda pid: (None, None)
    )

    result = monitor.collect_connections()

    assert len(result) == 1
    assert result[0]["protocol"] == "UDP"


# =========================================================
# AGENT RETRY TESTS
# =========================================================

def test_agent_retries_after_connection_failure(monkeypatch):

    class FakeClient:

        def __init__(self, *args, **kwargs):
            self.attempts = 0

        def load_token(self):
            return None

        def authenticate(self):
            return {
                "device": {
                    "device_name": "TEST"
                }
            }

        def submit_connections(self, connections):

            self.attempts += 1

            if self.attempts == 1:
                raise RuntimeError("Connection failed")

            return {
                "received_connections": 1,
                "stored_connections": 1
            }

        def close(self):
            pass

    client = FakeClient()

    monkeypatch.setattr(
        main,
        "NetWatchClient",
        lambda *args, **kwargs: client
    )

    monkeypatch.setattr(
        main,
        "collect_connections",
        lambda: [{}]
    )

    delays = []

    def fake_sleep(seconds):

        delays.append(seconds)

        if len(delays) == 2:
            raise KeyboardInterrupt

    monkeypatch.setattr(
        main.time,
        "sleep",
        fake_sleep
    )

    with pytest.raises(KeyboardInterrupt):
        main.run_agent()

    assert client.attempts == 2
    assert delays == [10, 10]


# =========================================================
# AUTHENTICATION REJECTION TESTS
# =========================================================

def test_agent_stops_on_authentication_rejection(monkeypatch):

    class FakeClient:

        def __init__(self, *args, **kwargs):
            pass

        def load_token(self):
            return None

        def authenticate(self):
            return {
                "device": {
                    "device_name": "TEST"
                }
            }

        def submit_connections(self, connections):

            http_error = make_http_error(401)

            raise RuntimeError(
                "Connection submission failed"
            ) from http_error

        def close(self):
            pass

    monkeypatch.setattr(
        main,
        "NetWatchClient",
        FakeClient
    )

    monkeypatch.setattr(
        main,
        "collect_connections",
        lambda: []
    )

    monkeypatch.setattr(
        main.time,
        "sleep",
        lambda seconds: pytest.fail(
            "Agent should stop immediately"
        )
    )

    main.run_agent()


def test_agent_stops_on_forbidden_authentication(monkeypatch):

    class FakeClient:

        def __init__(self, *args, **kwargs):
            pass

        def load_token(self):
            return None

        def authenticate(self):

            http_error = make_http_error(403)

            raise RuntimeError(
                "Device authentication failed"
            ) from http_error

        def close(self):
            pass

    monkeypatch.setattr(
        main,
        "NetWatchClient",
        FakeClient
    )

    monkeypatch.setattr(
        main.time,
        "sleep",
        lambda seconds: pytest.fail(
            "Agent should stop after HTTP 403"
        )
    )

    main.run_agent()


# =========================================================
# INITIAL AUTHENTICATION RETRY TEST
# =========================================================

def test_agent_retries_when_initial_authentication_temporarily_fails(
    monkeypatch
):

    class FakeClient:

        def __init__(self, *args, **kwargs):
            self.auth_attempts = 0

        def load_token(self):
            return None

        def authenticate(self):

            self.auth_attempts += 1

            if self.auth_attempts == 1:
                raise RuntimeError(
                    "Temporary server connection failure"
                )

            return {
                "device": {
                    "device_name": "TEST"
                }
            }

        def submit_connections(self, connections):

            http_error = make_http_error(401)

            raise RuntimeError(
                "Authentication rejected"
            ) from http_error

        def close(self):
            pass

    client = FakeClient()

    monkeypatch.setattr(
        main,
        "NetWatchClient",
        lambda *args, **kwargs: client
    )

    monkeypatch.setattr(
        main,
        "collect_connections",
        lambda: []
    )

    delays = []

    monkeypatch.setattr(
        main.time,
        "sleep",
        lambda seconds: delays.append(seconds)
    )

    main.run_agent()

    assert client.auth_attempts == 2
    assert delays == [10]


# =========================================================
# MISSING DEVICE TOKEN TEST
# =========================================================

def test_agent_stops_when_device_token_is_missing(monkeypatch):

    class FakeClient:

        def __init__(self, *args, **kwargs):
            pass

        def load_token(self):
            raise RuntimeError(
                "No saved device token found."
            )

        def close(self):
            pass

    monkeypatch.setattr(
        main,
        "NetWatchClient",
        FakeClient
    )

    monkeypatch.setattr(
        main.time,
        "sleep",
        lambda seconds: pytest.fail(
            "Agent should stop when token is missing"
        )
    )

    main.run_agent()

