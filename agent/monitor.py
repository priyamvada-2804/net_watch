import psutil


def get_process_information(pid):
    """
    Retrieve process name and executable path.
    """

    process_name = None
    process_path = None

    if pid is None or pid <= 0:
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
    Collect network connections from this computer.

    Returns connection information in the format
    accepted by the NetWatch central server.
    """

    connections = []
    seen = set()

    try:
        system_connections = psutil.net_connections(
            kind="inet"
        )

    except (psutil.AccessDenied, OSError):
        return connections

    for conn in system_connections:

        try:
            # Identify protocol
            protocol = (
                "TCP" if conn.type == 1 else "UDP"
            )

            # Ignore connections without remote endpoints
            if not conn.raddr:
                continue

            # Local endpoint
            local_ip = (
                conn.laddr.ip if conn.laddr else None
            )

            local_port = (
                conn.laddr.port if conn.laddr else None
            )

            # Remote endpoint
            remote_ip = conn.raddr.ip
            remote_port = conn.raddr.port

            # Connection state
            status = conn.status or "UNKNOWN"

            # Process information
            pid = conn.pid

            process_name, process_path = (
                get_process_information(pid)
            )

            # Prevent duplicate records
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
            continue

    return connections