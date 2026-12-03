from datetime import datetime

from backend.database import (
    insert_security_event,
    get_connection
)


def get_severity(risk_score):
    """
    Convert a numerical risk score into
    a human-readable severity level.
    """

    if risk_score >= 70:
        return "HIGH"

    if risk_score >= 40:
        return "THREAT"

    if risk_score >= 20:
        return "SUSPICIOUS"

    return "NORMAL"


def ensure_security_event_schema():
    """
    Make sure the security_events table contains
    the process_path column.

    This keeps the application compatible with
    databases created before process_path was added.
    """

    with get_connection() as database:

        columns = database.execute(
            """
            PRAGMA table_info(security_events)
            """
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


def event_already_exists(connection):
    """
    Check whether the same security event has
    already been recorded.

    Event identity is based on:

        event_type
        remote_ip
        remote_port
        process_name

    The risk score is intentionally NOT included.

    This prevents the same connection from creating
    multiple permanent events merely because its
    risk score changes over time.
    """

    remote_ip = connection.get(
        "remote_ip"
    )

    remote_port = connection.get(
        "remote_port"
    )

    process_name = connection.get(
        "process_name"
    )

    with get_connection() as database:

        row = database.execute(
            """
            SELECT id
            FROM security_events
            WHERE event_type = ?
              AND remote_ip = ?
              AND remote_port = ?
              AND process_name IS ?
            LIMIT 1
            """,
            (
                "NETWORK_ANOMALY",
                remote_ip,
                remote_port,
                process_name
            )
        ).fetchone()

    return row is not None


def create_security_event(connection):
    """
    Create a persistent security event when
    the connection has a risk score of 20 or higher.

    Duplicate events are prevented by
    event_already_exists().
    """

    # Make sure the database schema is ready.
    ensure_security_event_schema()

    risk_score = connection.get(
        "risk_score",
        0
    )

    # Scores below 20 are considered normal
    # and do not create persistent security events.
    if risk_score < 20:
        return None

    # Prevent duplicate persistent events.
    if event_already_exists(connection):
        return None

    severity = get_severity(
        risk_score
    )

    risk_reasons = connection.get(
        "risk_reasons",
        []
    )

    description = "; ".join(
        risk_reasons
    )

    event = {
        "timestamp": datetime.now().strftime(
            "%Y-%m-%d %H:%M:%S"
        ),

        "event_type": "NETWORK_ANOMALY",

        "severity": severity,

        "risk_score": risk_score,

        "remote_ip": connection.get(
            "remote_ip"
        ),

        "remote_port": connection.get(
            "remote_port"
        ),

        "process_name": connection.get(
            "process_name"
        ),

        "process_path": connection.get(
            "process_path"
        ),

        "pid": connection.get(
            "pid"
        ),

        "description": description,

        "status": "NEW"
    }

    insert_security_event(
        event
    )

    return event