
from datetime import datetime

from backend.database import (
    insert_security_event,
    get_connection
)


def get_severity(risk_score):
    """Convert a numerical risk score into a severity level."""

    if risk_score >= 70:
        return "HIGH"

    if risk_score >= 40:
        return "THREAT"

    if risk_score >= 20:
        return "SUSPICIOUS"

    return "NORMAL"


def ensure_security_event_schema():
    """Ensure the security_events table has process_path."""

    with get_connection() as database:

        columns = database.execute(
            "PRAGMA table_info(security_events)"
        ).fetchall()

        column_names = {
            column["name"]
            for column in columns
        }

        if "process_path" not in column_names:

            database.execute(
                """
                ALTER TABLE security_events
                ADD COLUMN process_path TEXT
                """
            )


def event_already_exists(connection, device_id=None):
    """
    Check whether the same event already exists.

    Duplicate detection is scoped to device_id.

    When device_id is None, only legacy records
    with NULL device_id are checked.
    """

    remote_ip = connection.get("remote_ip")
    remote_port = connection.get("remote_port")
    process_name = connection.get("process_name")

    with get_connection() as database:

        if device_id is None:

            row = database.execute(
                """
                SELECT id
                FROM security_events
                WHERE event_type = ?
                  AND remote_ip = ?
                  AND remote_port = ?
                  AND process_name IS ?
                  AND device_id IS NULL
                LIMIT 1
                """,
                (
                    "NETWORK_ANOMALY",
                    remote_ip,
                    remote_port,
                    process_name
                )
            ).fetchone()

        else:

            row = database.execute(
                """
                SELECT id
                FROM security_events
                WHERE event_type = ?
                  AND remote_ip = ?
                  AND remote_port = ?
                  AND process_name IS ?
                  AND device_id = ?
                LIMIT 1
                """,
                (
                    "NETWORK_ANOMALY",
                    remote_ip,
                    remote_port,
                    process_name,
                    device_id
                )
            ).fetchone()

    return row is not None


def create_security_event(connection, device_id=None):
    """
    Create a persistent security event when risk score
    is 20 or higher.

    device_id must come from the authenticated server-side
    device identity, never directly from submitted JSON.
    """

    ensure_security_event_schema()

    risk_score = connection.get("risk_score", 0)

    if risk_score < 20:
        return None

    if event_already_exists(connection, device_id):
        return None

    severity = get_severity(risk_score)

    risk_reasons = connection.get(
        "risk_reasons",
        []
    )

    description = "; ".join(
        str(reason) for reason in risk_reasons
    )

    event = {
        "timestamp": datetime.now().strftime(
            "%Y-%m-%d %H:%M:%S"
        ),

        "event_type": "NETWORK_ANOMALY",

        "severity": severity,

        "risk_score": risk_score,

        "remote_ip": connection.get("remote_ip"),

        "remote_port": connection.get("remote_port"),

        "process_name": connection.get("process_name"),

        "process_path": connection.get("process_path"),

        "pid": connection.get("pid"),

        "description": description,

        "status": "NEW",

        "device_id": device_id
    }

    insert_security_event(event)

    return event
