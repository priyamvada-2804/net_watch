import socket
from unittest.mock import MagicMock, patch

import psutil

from agent.monitor import (
    collect_connections,
    get_process_information,
)


def make_connection(
    socket_type=socket.SOCK_STREAM,
    remote_ip="8.8.8.8",
    remote_port=443,
    local_ip="192.168.1.10",
    local_port=50000,
    status="ESTABLISHED",
    pid=1234,
):
    conn = MagicMock()

    conn.type = socket_type
    conn.raddr = (
        MagicMock(ip=remote_ip, port=remote_port)
        if remote_ip is not None
        else None
    )
    conn.laddr = MagicMock(ip=local_ip, port=local_port)
    conn.status = status
    conn.pid = pid

    return conn


def test_collect_connections_identifies_tcp():

    conn = make_connection(socket.SOCK_STREAM)

    with patch(
        "agent.monitor.psutil.net_connections",
        return_value=[conn],
    ), patch(
        "agent.monitor.get_process_information",
        return_value=("test.exe", "C:\\test.exe"),
    ):

        result = collect_connections()

    assert len(result) == 1
    assert result[0]["protocol"] == "TCP"


def test_collect_connections_identifies_udp():

    conn = make_connection(socket.SOCK_DGRAM)

    with patch(
        "agent.monitor.psutil.net_connections",
        return_value=[conn],
    ), patch(
        "agent.monitor.get_process_information",
        return_value=("test.exe", "C:\\test.exe"),
    ):

        result = collect_connections()

    assert len(result) == 1
    assert result[0]["protocol"] == "UDP"


def test_collect_connections_ignores_unsupported_socket_type():

    conn = make_connection(socket.SOCK_RAW)

    with patch(
        "agent.monitor.psutil.net_connections",
        return_value=[conn],
    ):

        result = collect_connections()

    assert result == []


def test_collect_connections_removes_duplicates():

    conn1 = make_connection()
    conn2 = make_connection()

    with patch(
        "agent.monitor.psutil.net_connections",
        return_value=[conn1, conn2],
    ), patch(
        "agent.monitor.get_process_information",
        return_value=("test.exe", "C:\\test.exe"),
    ):

        result = collect_connections()

    assert len(result) == 1


def test_collect_connections_ignores_missing_remote_endpoint():

    conn = make_connection(remote_ip=None)

    with patch(
        "agent.monitor.psutil.net_connections",
        return_value=[conn],
    ):

        result = collect_connections()

    assert result == []


def test_get_process_information_returns_process_details():

    process = MagicMock()
    process.name.return_value = "test.exe"
    process.exe.return_value = "C:\\test.exe"

    with patch(
        "agent.monitor.psutil.Process",
        return_value=process,
    ):

        name, path = get_process_information(1234)

    assert name == "test.exe"
    assert path == "C:\\test.exe"


def test_collect_connections_handles_permission_error():

    with patch(
        "agent.monitor.psutil.net_connections",
        side_effect=psutil.AccessDenied,
    ):

        result = collect_connections()

    assert result == []


def test_collect_connections_skips_invalid_connection():

    conn = make_connection()

    # Simulate an invalid remote address object.
    conn.raddr = object()

    with patch(
        "agent.monitor.psutil.net_connections",
        return_value=[conn],
    ):

        result = collect_connections()

    assert result == []