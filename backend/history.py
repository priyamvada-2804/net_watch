
from datetime import datetime

from backend.database import (
    initialize_database,
    insert_connection,
    get_all_connections
)


MAX_HISTORY = 1000


# Make sure the database and required
# schema migrations are ready.
initialize_database()


def record_connections(connections, device_id=None):
    """
    Record the current network snapshot
    in the SQLite database.

    When device_id is supplied, every saved
    connection is associated with that device.

    Existing callers without device_id remain
    compatible with legacy functionality.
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

        remote_ip = connection.get(
            "remote_ip"
        )

        # Do not store localhost traffic
        # in behavioral history.
        if remote_ip in localhost_addresses:
            continue

        record = {
            "timestamp": timestamp,

            "local_ip": connection.get(
                "local_ip"
            ),

            "local_port": connection.get(
                "local_port"
            ),

            "remote_ip": remote_ip,

            "remote_port": connection.get(
                "remote_port"
            ),

            "status": connection.get(
                "status"
            ),

            "pid": connection.get(
                "pid"
            ),

            "process_name": connection.get(
                "process_name"
            ),

            "process_path": connection.get(
                "process_path"
            ),

            "risk_score": connection.get(
                "risk_score",
                0
            ),

            "risk_reasons": connection.get(
                "risk_reasons",
                []
            ),

            "traffic_type": connection.get(
                "traffic_type"
            ),

            "protocol": connection.get(
                "protocol"
            ),

            "device_id": device_id
        }

        insert_connection(record)


def get_connection_history(device_id=None):
    """
    Retrieve historical network connections.

    When device_id is supplied, retrieve only
    that device's records.

    When device_id is omitted, preserve the
    existing trusted-dashboard behavior.

    The history is limited to the most recent
    MAX_HISTORY records.
    """

    history = get_all_connections(
        device_id=device_id
    )

    if len(history) > MAX_HISTORY:
        history = history[-MAX_HISTORY:]

    return history
