from datetime import datetime

from backend.database import (
    initialize_database,
    insert_connection,
    get_all_connections,
    record_device_report as save_device_report
)


# =========================================================
# CONFIGURATION
# =========================================================

MAX_HISTORY = 1000

initialize_database()


# =========================================================
# LEGACY CONNECTION HISTORY
# =========================================================

def record_connections(connections, device_id=None):
    """
    Record individual connection observations.

    Preserves existing legacy history functionality.

    Legacy records can still use device_id=None.
    """

    timestamp = datetime.now().strftime(
        "%Y-%m-%d %H:%M:%S"
    )

    localhost_addresses = {
        "127.0.0.1",
        "::1",
        "localhost"
    }

    for connection in connections:

        remote_ip = connection.get("remote_ip")

        if remote_ip in localhost_addresses:
            continue

        record = {
            "timestamp": timestamp,
            "local_ip": connection.get("local_ip"),
            "local_port": connection.get("local_port"),
            "remote_ip": remote_ip,
            "remote_port": connection.get("remote_port"),
            "status": connection.get("status"),
            "pid": connection.get("pid"),
            "process_name": connection.get("process_name"),
            "process_path": connection.get("process_path"),
            "risk_score": connection.get("risk_score", 0),
            "risk_reasons": connection.get("risk_reasons", []),
            "traffic_type": connection.get("traffic_type"),
            "protocol": connection.get("protocol"),
            "device_id": device_id
        }

        insert_connection(record)


# =========================================================
# DEVICE SNAPSHOT REPORT
# =========================================================

def record_device_snapshot(
    connections,
    device_id,
    submission_id=None,
    security_events=None
):
    """
    Record a complete device snapshot.

    Creates a report even when the device submits
    zero connections.

    Supports idempotent submissions using submission_id.

    Passes security events to the database so they can
    be stored atomically with the report and connections.

    Returns report metadata.
    """

    if not isinstance(connections, list):
        raise ValueError("Connections must be a list")

    if security_events is None:
        security_events = []

    if not isinstance(security_events, list):
        raise ValueError("Security events must be a list")

    timestamp = datetime.now().strftime(
        "%Y-%m-%d %H:%M:%S"
    )

    report_connections = []

    for connection in connections:

        record = {
            "timestamp": timestamp,
            "local_ip": connection.get("local_ip"),
            "local_port": connection.get("local_port"),
            "remote_ip": connection.get("remote_ip"),
            "remote_port": connection.get("remote_port"),
            "status": connection.get("status"),
            "pid": connection.get("pid"),
            "process_name": connection.get("process_name"),
            "process_path": connection.get("process_path"),
            "risk_score": connection.get("risk_score", 0),
            "risk_reasons": connection.get("risk_reasons", []),
            "traffic_type": connection.get("traffic_type"),
            "protocol": connection.get("protocol")
        }

        report_connections.append(record)

    return save_device_report(
        device_id,
        report_connections,
        submission_id=submission_id,
        security_events=security_events
    )


# =========================================================
# CONNECTION HISTORY RETRIEVAL
# =========================================================

def get_connection_history(
    device_id=None,
    remote_devices_only=False
):
    """
    Retrieve connection history.

    Parameters:
        device_id:
            Retrieves history for one specific device.

        remote_devices_only:
            When True and device_id is None, retrieves
            only records belonging to registered remote
            devices.

            Excludes legacy local-server records where
            device_id is NULL.

    Returns:
        The latest MAX_HISTORY observations.
    """

    history = get_all_connections(
        device_id=device_id,
        remote_devices_only=remote_devices_only
    )

    if len(history) > MAX_HISTORY:
        history = history[-MAX_HISTORY:]

    return history
