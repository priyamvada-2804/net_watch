
import ipaddress

import psutil


# NetWatch's own local Flask server
NETWATCH_PORT = 5000


def is_netwatch_process(pid):
    """
    Check whether a process belongs to the
    currently running NetWatch Flask application.
    """

    if pid is None:
        return False

    try:
        process = psutil.Process(pid)
        command_line = process.cmdline()

        return (
            "-m" in command_line
            and "backend.app" in command_line
        )

    except (
        psutil.NoSuchProcess,
        psutil.AccessDenied,
        psutil.ZombieProcess,
    ):
        return False


def classify_traffic(ip, remote_port=None, pid=None):
    """
    Classify a connection as:
    NETWATCH_INTERNAL, LOCAL, PRIVATE, EXTERNAL, or UNKNOWN.
    """

    if not ip:
        return "UNKNOWN"

    try:
        address = ipaddress.ip_address(ip)

    except ValueError:
        return "UNKNOWN"

   # Only classify as NetWatch internal when the process
   # itself is confirmed to be the NetWatch application.
    if address.is_loopback and remote_port == NETWATCH_PORT:
        if is_netwatch_process(pid):
            return "NETWATCH_INTERNAL"

        # The process is unknown, so do not assume this is NetWatch.
        return "LOCAL"

    
    # NetWatch's own external monitoring traffic
    if is_netwatch_process(pid):
        return "NETWATCH_INTERNAL"

    # Other localhost traffic
    if address.is_loopback:
        return "LOCAL"

    # Private LAN traffic
    if address.is_private:
        return "PRIVATE"

    # Addresses that should not be treated as ordinary
    # public Internet destinations
    if (
        address.is_link_local
        or address.is_unspecified
        or address.is_multicast
        or address.is_reserved
    ):
        return "UNKNOWN"

    return "EXTERNAL"


def get_process_information(pid):
    """
    Get the process name and executable path.

    Returns:
        (process_name, process_path)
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


def get_network_connections():
    """
    Collect network connections with a remote endpoint.

    Existing fields are preserved, including process_path.
    executable_path is provided as an additional alias.
    """

    connections = []
    seen = set()

    try:
        system_connections = psutil.net_connections(kind="inet")
    except (psutil.AccessDenied, OSError):
        return connections

    for conn in system_connections:
        try:
            # TCP = 1, UDP = 2
            protocol = "TCP" if conn.type == 1 else "UDP"

            # Ignore connections without a remote address
            if not conn.raddr:
                continue

            # Local endpoint
            local_ip = conn.laddr.ip if conn.laddr else None
            local_port = conn.laddr.port if conn.laddr else None

            # Remote endpoint
            remote_ip = conn.raddr.ip
            remote_port = conn.raddr.port

            # Connection state
            status = conn.status or "UNKNOWN"

            # Process information
            pid = conn.pid

            process_name, process_path = get_process_information(pid)

            # Classify traffic
            traffic_type = classify_traffic(
                remote_ip,
                remote_port,
                pid,
            )

            # Unique connection identifier
            connection_key = (
                local_ip,
                local_port,
                remote_ip,
                remote_port,
                status,
                pid,
                protocol,
            )

            # Remove duplicates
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
                "executable_path": process_path,
                "traffic_type": traffic_type,
            })

        except (
            AttributeError,
            OSError,
            TypeError,
            ValueError,
        ):
            # Skip incomplete records without stopping collection.
            continue

    return connections


if __name__ == "__main__":
    connections = get_network_connections()

    print("Active Network Connections:")
    print("-" * 50)
    print(f"Total connections: {len(connections)}")

    for connection in connections:
        print(connection)
