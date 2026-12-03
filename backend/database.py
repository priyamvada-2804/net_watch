import sqlite3
import os
import json
from contextlib import contextmanager


BASE_DIR = os.path.dirname(
    os.path.dirname(
        os.path.abspath(__file__)
    )
)

DATABASE_PATH = os.path.join(
    BASE_DIR,
    "netwatch.db"
)


@contextmanager
def get_connection():
    """
    Open a SQLite database connection.

    The connection is automatically committed
    and closed after use.
    """

    connection = sqlite3.connect(
        DATABASE_PATH
    )

    connection.row_factory = sqlite3.Row

    try:
        yield connection
        connection.commit()

    except Exception:
        connection.rollback()
        raise

    finally:
        connection.close()


def initialize_database():
    """
    Create the NetWatch database tables
    if they do not already exist.

    Also performs safe migrations for
    newly added columns.
    """

    with get_connection() as connection:

        # -------------------------------------------------
        # Connection history table
        # -------------------------------------------------

        connection.execute(
            """
            CREATE TABLE IF NOT EXISTS
            connection_history (

                id INTEGER PRIMARY KEY AUTOINCREMENT,

                timestamp TEXT NOT NULL,

                local_ip TEXT,

                local_port INTEGER,

                remote_ip TEXT,

                remote_port INTEGER,

                status TEXT,

                pid INTEGER,

                process_name TEXT,

                process_path TEXT,

                risk_score INTEGER DEFAULT 0,

                risk_reasons TEXT,

                traffic_type TEXT,

                protocol TEXT
            )
            """
        )

        # -------------------------------------------------
        # Connection history migration
        # -------------------------------------------------

        columns = connection.execute(
            """
            PRAGMA table_info(connection_history)
            """
        ).fetchall()

        column_names = {
            column["name"]
            for column in columns
        }

        if "process_path" not in column_names:

            connection.execute(
                """
                ALTER TABLE connection_history
                ADD COLUMN process_path TEXT
                """
            )

        # -------------------------------------------------
        # Security events table
        # -------------------------------------------------

        connection.execute(
            """
            CREATE TABLE IF NOT EXISTS
            security_events (

                id INTEGER PRIMARY KEY AUTOINCREMENT,

                timestamp TEXT NOT NULL,

                event_type TEXT,

                severity TEXT,

                risk_score INTEGER DEFAULT 0,

                remote_ip TEXT,

                remote_port INTEGER,

                process_name TEXT,

                process_path TEXT,

                pid INTEGER,

                description TEXT,

                status TEXT DEFAULT 'NEW'
            )
            """
        )

        # -------------------------------------------------
        # Security events migration
        # -------------------------------------------------

        security_event_columns = connection.execute(
            """
            PRAGMA table_info(security_events)
            """
        ).fetchall()

        security_event_column_names = {
            column["name"]
            for column in security_event_columns
        }

        if "process_path" not in security_event_column_names:

            connection.execute(
                """
                ALTER TABLE security_events
                ADD COLUMN process_path TEXT
                """
            )


def insert_connection(record):
    """
    Insert one network connection observation
    into the database.
    """

    risk_reasons = json.dumps(
        record.get(
            "risk_reasons",
            []
        )
    )

    with get_connection() as connection:

        connection.execute(
            """
            INSERT INTO connection_history (

                timestamp,
                local_ip,
                local_port,
                remote_ip,
                remote_port,
                status,
                pid,
                process_name,
                process_path,
                risk_score,
                risk_reasons,
                traffic_type,
                protocol

            )

            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                record.get("timestamp"),
                record.get("local_ip"),
                record.get("local_port"),
                record.get("remote_ip"),
                record.get("remote_port"),
                record.get("status"),
                record.get("pid"),
                record.get("process_name"),
                record.get("process_path"),
                record.get("risk_score", 0),
                risk_reasons,
                record.get("traffic_type"),
                record.get("protocol")
            )
        )


def get_all_connections():
    """
    Retrieve all historical connections
    and convert risk reasons back into
    Python lists.
    """

    with get_connection() as connection:

        rows = connection.execute(
            """
            SELECT *
            FROM connection_history
            ORDER BY id ASC
            """
        ).fetchall()

    connections = []

    for row in rows:

        record = dict(row)

        try:
            record["risk_reasons"] = json.loads(
                record.get(
                    "risk_reasons",
                    "[]"
                )
            )

        except (
            json.JSONDecodeError,
            TypeError
        ):
            record["risk_reasons"] = []

        connections.append(record)

    return connections


def insert_security_event(event):
    """
    Insert one security event into the database.
    """

    with get_connection() as connection:

        connection.execute(
            """
            INSERT INTO security_events (

                timestamp,
                event_type,
                severity,
                risk_score,
                remote_ip,
                remote_port,
                process_name,
                process_path,
                pid,
                description,
                status

            )

            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                event.get("timestamp"),
                event.get("event_type"),
                event.get("severity"),
                event.get("risk_score", 0),
                event.get("remote_ip"),
                event.get("remote_port"),
                event.get("process_name"),
                event.get("process_path"),
                event.get("pid"),
                event.get("description"),
                event.get("status", "NEW")
            )
        )


def get_all_security_events():
    """
    Retrieve all security events from
    the database.
    """

    with get_connection() as connection:

        rows = connection.execute(
            """
            SELECT *
            FROM security_events
            ORDER BY id ASC
            """
        ).fetchall()

    return [
        dict(row)
        for row in rows
    ]


def update_security_event_status(
    event_id,
    status
):
    """
    Update the lifecycle status of a
    security event.

    Supported statuses:

        NEW
        ACKNOWLEDGED
        RESOLVED
    """

    allowed_statuses = {
        "NEW",
        "ACKNOWLEDGED",
        "RESOLVED"
    }

    if status not in allowed_statuses:
        raise ValueError(
            "Invalid security event status"
        )

    with get_connection() as connection:

        cursor = connection.execute(
            """
            UPDATE security_events

            SET status = ?

            WHERE id = ?
            """,
            (
                status,
                event_id
            )
        )

        return cursor.rowcount > 0


def get_security_event(
    event_id
):
    """
    Retrieve one security event
    by its database ID.
    """

    with get_connection() as connection:

        row = connection.execute(
            """
            SELECT *
            FROM security_events

            WHERE id = ?

            LIMIT 1
            """,
            (
                event_id,
            )
        ).fetchone()

    if row is None:
        return None

    return dict(row)


# ---------------------------------------------------------
# Initialize the database when this module is imported.
# ---------------------------------------------------------

initialize_database()