import socket

import psutil


def get_process_information(pid):
    """
    Retrieve process name and executable path.

    Handles processes that disappear during collection
    and processes for which access is restricted.
    """

    process_name = None
    process_path = None

    if (
        pid is None
        or not isinstance(pid, int)
        or isinstance(pid, bool)
        or pid <= 0
    ):
        return process_name, process_path

    try:
        process = psutil.Process(pid)

        try:
            process_name = process.name() or None

        except (
            psutil.NoSuchProcess,
            psutil.AccessDenied,
            psutil.ZombieProcess,
        ):
            pass

        try:
            process_path = process.exe() or None

        except (
            psutil.NoSuchProcess,
            psutil.AccessDenied,
            psutil.ZombieProcess,
        ):
            pass

    except (
        psutil.NoSuchProcess,
        psutil.AccessDenied,
        psutil.ZombieProcess,
    ):
        pass

    return process_name, process_path


def collect_connections():
    """
    Collect TCP and UDP network connections from this computer.

    Returns connection information in the format accepted
    by the NetWatch central server.

    Collected information:
        - Local IP address
        - Local port
        - Remote IP address
        - Remote port
        - Connection status
        - Protocol
        - Process ID
        - Process name
        - Executable path

    Duplicate records are removed.

    Connections without remote endpoints are ignored.
    Unsupported socket types are ignored.
    """

    connections = []
    seen = set()

    # --------------------------------------------------------
    # COLLECT SYSTEM NETWORK CONNECTIONS
    # --------------------------------------------------------

    try:

        system_connections = psutil.net_connections(
            kind="inet"
        )

    except (
        psutil.AccessDenied,
        OSError,
    ):

        return connections

    # --------------------------------------------------------
    # PROCESS EACH CONNECTION
    # --------------------------------------------------------

    for conn in system_connections:

        try:

            # ------------------------------------------------
            # IDENTIFY PROTOCOL
            # ------------------------------------------------

            if conn.type == socket.SOCK_STREAM:

                protocol = "TCP"

            elif conn.type == socket.SOCK_DGRAM:

                protocol = "UDP"

            else:

                continue

            # ------------------------------------------------
            # VERIFY REMOTE ENDPOINT
            # ------------------------------------------------

            if not conn.raddr:

                continue

            # ------------------------------------------------
            # LOCAL ENDPOINT
            # ------------------------------------------------

            local_ip = (
                conn.laddr.ip
                if conn.laddr
                else None
            )

            local_port = (
                conn.laddr.port
                if conn.laddr
                else None
            )

            # ------------------------------------------------
            # REMOTE ENDPOINT
            # ------------------------------------------------

            remote_ip = conn.raddr.ip

            remote_port = conn.raddr.port

            # ------------------------------------------------
            # CONNECTION STATUS
            # ------------------------------------------------

            status = conn.status or "UNKNOWN"

            # ------------------------------------------------
            # PROCESS INFORMATION
            # ------------------------------------------------

            pid = conn.pid

            process_name, process_path = (
                get_process_information(pid)
            )

            # ------------------------------------------------
            # DUPLICATE DETECTION
            # ------------------------------------------------

            connection_key = (

                local_ip,

                local_port,

                remote_ip,

                remote_port,

                status,

                pid,

                protocol,

            )

            if connection_key in seen:

                continue

            seen.add(connection_key)

            # ------------------------------------------------
            # STORE CONNECTION
            # ------------------------------------------------

            connections.append({

                "local_ip": local_ip,

                "local_port": local_port,

                "remote_ip": remote_ip,

                "remote_port": remote_port,

                "status": status,

                "protocol": protocol,

                "pid": pid,

                "process_name": process_name,

                "process_path": process_path,

            })

        except (
            AttributeError,
            OSError,
            TypeError,
            ValueError,
        ):

            # Ignore individual malformed or unavailable
            # connection records without stopping collection.

            continue

    return connections
