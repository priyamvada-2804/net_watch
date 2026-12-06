from types import SimpleNamespace

import psutil

from agent import monitor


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


def test_collect_connections_handles_access_denied(
    monkeypatch
):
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