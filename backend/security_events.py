from backend.database import (
    insert_security_event,
    get_connection,
    current_timestamp
)


# =========================================================
# SEVERITY CLASSIFICATION
# =========================================================

def get_severity(risk_score):
    """Convert a numerical risk score into a severity level."""

    if risk_score >= 70:
        return "HIGH"

    if risk_score >= 40:
        return "THREAT"

    if risk_score >= 20:
        return "SUSPICIOUS"

    return "NORMAL"


# =========================================================
# SECURITY EVENT SCHEMA
# =========================================================

def ensure_security_event_schema():
    """
    Ensure the security_events table has process_path.

    Retained for compatibility with existing databases.
    """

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


# =========================================================
# SECURITY EVENT BUILDER
# =========================================================

def build_security_event(
    connection,
    device_id=None,
    timestamp=None
):
    """
    Build a security event without inserting it.

    This function performs no database writes.

    It can safely be used by the device reporting
    transaction to store reports, connections and
    security events atomically.

    device_id must come from authenticated server-side
    identity, never from submitted connection data.

    Returns:
        Event dictionary when risk_score >= 20.
        None when risk_score < 20.
    """

    if not isinstance(connection, dict):
        raise ValueError("Invalid connection data")

    risk_score = connection.get(
        "risk_score",
        0
    )

    if (
        not isinstance(risk_score, (int, float))
        or isinstance(risk_score, bool)
    ):
        raise ValueError("Invalid risk score")

    if risk_score < 20:
        return None

    risk_reasons = connection.get(
        "risk_reasons",
        []
    )

    if not isinstance(risk_reasons, list):
        raise ValueError("Invalid risk reasons")

    severity = get_severity(risk_score)

    description = "; ".join(
        str(reason)
        for reason in risk_reasons
    )

    return {
        "timestamp": timestamp or current_timestamp(),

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


# =========================================================
# EXISTING EVENT DUPLICATE DETECTION
# =========================================================

def event_already_exists(connection, device_id=None):
    """
    Check whether the same event already exists.

    Duplicate detection is scoped to device_id.

    When device_id is None, only legacy records
    with NULL device_id are checked.

    Retained for the existing server-local
    security-event workflow.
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


# =========================================================
# SECURITY EVENT CREATION
# =========================================================

def create_security_event(connection, device_id=None):
    """
    Create and persist a security event when
    risk_score is 20 or higher.

    This function retains the existing server-local
    event creation workflow.

    For agent reports, use build_security_event()
    and insert the event within the report transaction.

    device_id must come from authenticated server-side
    identity, never directly from submitted JSON.
    """

    ensure_security_event_schema()

    event = build_security_event(
        connection=connection,
        device_id=device_id
    )

    if event is None:
        return None

    if event_already_exists(connection, device_id):
        return None

    insert_security_event(event)

    return event
