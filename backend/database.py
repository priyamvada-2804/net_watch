
import sqlite3
import os
import json
import uuid
import secrets
import hashlib

from datetime import datetime, timezone
from contextlib import contextmanager


# =========================================================
# DATABASE CONFIGURATION
# =========================================================

BASE_DIR = os.path.dirname(
    os.path.dirname(
        os.path.abspath(__file__)
    )
)

DATABASE_PATH = os.path.join(
    BASE_DIR,
    "netwatch.db"
)


def current_timestamp():
    """Return a UTC timestamp in ISO format."""

    return datetime.now(
        timezone.utc
    ).isoformat(timespec="seconds")


# =========================================================
# DATABASE CONNECTION
# =========================================================

@contextmanager
def get_connection():
    """
    Open a SQLite database connection.

    Automatically commits successful operations
    and rolls back failed operations.
    """

    connection = sqlite3.connect(
        DATABASE_PATH,
        timeout=30
    )

    connection.row_factory = sqlite3.Row

    try:
        connection.execute("PRAGMA busy_timeout = 30000")

        yield connection

        connection.commit()

    except Exception:
        connection.rollback()
        raise

    finally:
        connection.close()


# =========================================================
# HELPER: CHECK EXISTING TABLE COLUMNS
# =========================================================

def get_table_columns(connection, table_name):
    """Return the column names of an existing table."""

    rows = connection.execute(
        f"PRAGMA table_info({table_name})"
    ).fetchall()

    return {
        row["name"]
        for row in rows
    }


def add_column_if_missing(
    connection,
    table_name,
    column_name,
    column_definition
):
    """Safely add a column if it does not exist."""

    columns = get_table_columns(
        connection,
        table_name
    )

    if column_name not in columns:

        connection.execute(
            f"""
            ALTER TABLE {table_name}
            ADD COLUMN {column_name} {column_definition}
            """
        )


# =========================================================
# DATABASE INITIALIZATION AND MIGRATIONS
# =========================================================

def initialize_database():
    """
    Create NetWatch tables and perform safe migrations.

    Existing records are preserved.
    Older records receive NULL device_id values.
    """

    with get_connection() as connection:

        # -------------------------------------------------
        # 1. DEVICES TABLE
        # -------------------------------------------------

        connection.execute(
            """
            CREATE TABLE IF NOT EXISTS devices (

                device_id TEXT PRIMARY KEY,

                device_name TEXT NOT NULL,

                device_token_hash TEXT NOT NULL UNIQUE,

                status TEXT NOT NULL DEFAULT 'ACTIVE'
                    CHECK(status IN ('ACTIVE', 'REVOKED', 'INACTIVE')),

                registered_at TEXT NOT NULL,

                last_seen TEXT

            )
            """
        )

        # -------------------------------------------------
        # 2. CONNECTION HISTORY TABLE
        # -------------------------------------------------

        connection.execute(
            """
            CREATE TABLE IF NOT EXISTS connection_history (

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

                protocol TEXT,

                device_id TEXT

            )
            """
        )

        # Safe migrations for existing connection records.

        add_column_if_missing(
            connection,
            "connection_history",
            "process_path",
            "TEXT"
        )

        add_column_if_missing(
            connection,
            "connection_history",
            "device_id",
            "TEXT"
        )

        # -------------------------------------------------
        # 3. SECURITY EVENTS TABLE
        # -------------------------------------------------

        connection.execute(
            """
            CREATE TABLE IF NOT EXISTS security_events (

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

                status TEXT DEFAULT 'NEW',

                device_id TEXT

            )
            """
        )

        # Safe migrations for existing security events.

        add_column_if_missing(
            connection,
            "security_events",
            "process_path",
            "TEXT"
        )

        add_column_if_missing(
            connection,
            "security_events",
            "device_id",
            "TEXT"
        )

        # -------------------------------------------------
        # 4. DATABASE INDEXES
        # -------------------------------------------------

        connection.execute(
            """
            CREATE INDEX IF NOT EXISTS
            idx_connection_device_id

            ON connection_history(device_id)
            """
        )

        connection.execute(
            """
            CREATE INDEX IF NOT EXISTS
            idx_security_device_id

            ON security_events(device_id)
            """
        )

        connection.execute(
            """
            CREATE INDEX IF NOT EXISTS
            idx_devices_status

            ON devices(status)
            """
        )

        connection.execute(
            """
            CREATE INDEX IF NOT EXISTS
            idx_connection_timestamp

            ON connection_history(timestamp)
            """
        )

        connection.execute(
            """
            CREATE INDEX IF NOT EXISTS
            idx_security_timestamp

            ON security_events(timestamp)
            """
        )


# =========================================================
# DEVICE REGISTRATION
# =========================================================

def register_device(device_name):
    """
    Register a new monitoring device.

    A random device ID and high-entropy token
    are generated.

    Only the SHA-256 token hash is stored.

    The plaintext token is returned ONCE and must
    be securely delivered to the intended agent.
    """

    if not isinstance(device_name, str):
        raise ValueError("Invalid device name")

    device_name = device_name.strip()

    if not device_name or len(device_name) > 100:
        raise ValueError("Invalid device name")

    device_id = str(uuid.uuid4())

    device_token = secrets.token_urlsafe(32)

    token_hash = hashlib.sha256(
        device_token.encode("utf-8")
    ).hexdigest()

    timestamp = current_timestamp()

    with get_connection() as connection:

        connection.execute(
            """
            INSERT INTO devices (

                device_id,
                device_name,
                device_token_hash,
                status,
                registered_at,
                last_seen

            )

            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (
                device_id,
                device_name,
                token_hash,
                "ACTIVE",
                timestamp,
                None
            )
        )

    # Plaintext token is returned once.
    # Never store it in the database.

    return {
        "device_id": device_id,
        "device_name": device_name,
        "device_token": device_token,
        "status": "ACTIVE",
        "registered_at": timestamp
    }


# =========================================================
# DEVICE AUTHENTICATION
# =========================================================

def authenticate_device(device_token):
    """
    Authenticate a device using its secret token.

    Returns safe device information when valid.
    Returns None when invalid or revoked.
    """

    if not isinstance(device_token, str):
        return None

    if not device_token:
        return None

    token_hash = hashlib.sha256(
        device_token.encode("utf-8")
    ).hexdigest()

    with get_connection() as connection:

        row = connection.execute(
            """
            SELECT
                device_id,
                device_name,
                status

            FROM devices

            WHERE device_token_hash = ?

            LIMIT 1
            """,
            (token_hash,)
        ).fetchone()

    if row is None:
        return None

    if row["status"] != "ACTIVE":
        return None

    return dict(row)


# =========================================================
# DEVICE MANAGEMENT
# =========================================================

def get_device(device_id):
    """Retrieve one device without exposing its token hash."""

    with get_connection() as connection:

        row = connection.execute(
            """
            SELECT
                device_id,
                device_name,
                status,
                registered_at,
                last_seen

            FROM devices

            WHERE device_id = ?

            LIMIT 1
            """,
            (device_id,)
        ).fetchone()

    if row is None:
        return None

    return dict(row)


def get_all_devices():
    """Retrieve all registered devices safely."""

    with get_connection() as connection:

        rows = connection.execute(
            """
            SELECT
                device_id,
                device_name,
                status,
                registered_at,
                last_seen

            FROM devices

            ORDER BY registered_at DESC
            """
        ).fetchall()

    return [
        dict(row)
        for row in rows
    ]


def update_device_last_seen(device_id):
    """Update the last communication time of an active device."""

    with get_connection() as connection:

        cursor = connection.execute(
            """
            UPDATE devices

            SET last_seen = ?

            WHERE device_id = ?
            AND status = 'ACTIVE'
            """,
            (
                current_timestamp(),
                device_id
            )
        )

        return cursor.rowcount > 0


def update_device_status(device_id, status):
    """
    Change a device's status.

    Allowed values:
        ACTIVE
        INACTIVE
        REVOKED
    """

    allowed_statuses = {
        "ACTIVE",
        "INACTIVE",
        "REVOKED"
    }

    if status not in allowed_statuses:
        raise ValueError("Invalid device status")

    with get_connection() as connection:

        cursor = connection.execute(
            """
            UPDATE devices

            SET status = ?

            WHERE device_id = ?
            """,
            (
                status,
                device_id
            )
        )

        return cursor.rowcount > 0


# =========================================================
# CONNECTION HISTORY INSERTION
# =========================================================

def insert_connection(record):
    """
    Insert one network connection observation.

    device_id is optional for backward compatibility.

    New agent submissions should supply a registered,
    authenticated device_id.
    """

    if not record.get("timestamp"):
        raise ValueError("Timestamp is required")

    device_id = record.get("device_id")

    with get_connection() as connection:

        if device_id is not None:

            device = connection.execute(
                """
                SELECT status
                FROM devices
                WHERE device_id = ?
                """,
                (device_id,)
            ).fetchone()

            if device is None or device["status"] != "ACTIVE":
                raise ValueError("Invalid or inactive device")

        risk_reasons = json.dumps(
            record.get("risk_reasons", [])
        )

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
                protocol,
                device_id

            )

            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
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
                record.get("protocol"),
                device_id
            )
        )


# =========================================================
# CONNECTION HISTORY RETRIEVAL
# =========================================================

def get_all_connections(device_id=None):
    """
    Retrieve connection history.

    No device_id:
        Return all records (for trusted central
        administration and legacy callers).

    With device_id:
        Return only records belonging to that device.
    """

    with get_connection() as connection:

        if device_id is None:

            rows = connection.execute(
                """
                SELECT *
                FROM connection_history
                ORDER BY id ASC
                """
            ).fetchall()

        else:

            rows = connection.execute(
                """
                SELECT *
                FROM connection_history

                WHERE device_id = ?

                ORDER BY id ASC
                """,
                (device_id,)
            ).fetchall()

    connections = []

    for row in rows:

        record = dict(row)

        try:
            record["risk_reasons"] = json.loads(
                record.get("risk_reasons") or "[]"
            )

        except (
            json.JSONDecodeError,
            TypeError
        ):
            record["risk_reasons"] = []

        connections.append(record)

    return connections


# =========================================================
# SECURITY EVENT INSERTION
# =========================================================

def insert_security_event(event):
    """
    Insert one security event.

    device_id is optional for backward compatibility.
    """

    device_id = event.get("device_id")

    with get_connection() as connection:

        if device_id is not None:

            device = connection.execute(
                """
                SELECT status
                FROM devices
                WHERE device_id = ?
                """,
                (device_id,)
            ).fetchone()

            if device is None or device["status"] != "ACTIVE":
                raise ValueError("Invalid or inactive device")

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
                status,
                device_id

            )

            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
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
                event.get("status", "NEW"),
                device_id
            )
        )


# =========================================================
# SECURITY EVENT RETRIEVAL
# =========================================================

def get_all_security_events(device_id=None):
    """
    Retrieve security events.

    With device_id:
        Return only events belonging to that device.

    Without device_id:
        Return all events for trusted admin use.
    """

    with get_connection() as connection:

        if device_id is None:

            rows = connection.execute(
                """
                SELECT *
                FROM security_events
                ORDER BY id ASC
                """
            ).fetchall()

        else:

            rows = connection.execute(
                """
                SELECT *
                FROM security_events

                WHERE device_id = ?

                ORDER BY id ASC
                """,
                (device_id,)
            ).fetchall()

    return [
        dict(row)
        for row in rows
    ]


# =========================================================
# SECURITY EVENT STATUS UPDATE
# =========================================================

def update_security_event_status(
    event_id,
    status,
    device_id=None
):
    """
    Update security event status.

    Supported statuses:
        NEW
        ACKNOWLEDGED
        RESOLVED

    Optional device_id restricts the update
    to one device's records.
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

        if device_id is None:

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

        else:

            cursor = connection.execute(
                """
                UPDATE security_events

                SET status = ?

                WHERE id = ?
                AND device_id = ?
                """,
                (
                    status,
                    event_id,
                    device_id
                )
            )

        return cursor.rowcount > 0


# =========================================================
# GET ONE SECURITY EVENT
# =========================================================

def get_security_event(
    event_id,
    device_id=None
):
    """
    Retrieve one security event.

    Optional device_id restricts the lookup.
    """

    with get_connection() as connection:

        if device_id is None:

            row = connection.execute(
                """
                SELECT *
                FROM security_events

                WHERE id = ?

                LIMIT 1
                """,
                (event_id,)
            ).fetchone()

        else:

            row = connection.execute(
                """
                SELECT *
                FROM security_events

                WHERE id = ?
                AND device_id = ?

                LIMIT 1
                """,
                (
                    event_id,
                    device_id
                )
            ).fetchone()

    if row is None:
        return None

    return dict(row)


# =========================================================
# INITIALIZE DATABASE
# =========================================================

initialize_database()
