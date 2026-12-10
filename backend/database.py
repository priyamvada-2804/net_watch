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

MAX_DEVICE_NAME_LENGTH = 100
MAX_DEVICE_TOKEN_LENGTH = 512


# =========================================================
# UTC TIMESTAMP
# =========================================================

def current_timestamp():
    """Return a timezone-aware UTC timestamp."""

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

    Successful operations are committed.
    Failed operations are rolled back.
    """

    connection = sqlite3.connect(
        DATABASE_PATH,
        timeout=30
    )

    connection.row_factory = sqlite3.Row

    try:

        connection.execute(
            "PRAGMA busy_timeout = 30000"
        )

        connection.execute(
            "PRAGMA foreign_keys = ON"
        )

        yield connection

        connection.commit()

    except Exception:

        connection.rollback()
        raise

    finally:

        connection.close()


# =========================================================
# DATABASE SCHEMA HELPERS
# =========================================================

def get_table_columns(connection, table_name):
    """Return the column names of an existing table."""

    allowed_tables = {
        "devices",
        "device_reports",
        "connection_history",
        "security_events"
    }

    if table_name not in allowed_tables:
        raise ValueError("Invalid table name")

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
    """Safely add a missing database column."""

    allowed_columns = {
        "connection_history": {
            "process_path",
            "device_id",
            "report_id"
        },
        "security_events": {
            "process_path",
            "device_id"
        },
        "device_reports": {
            "submission_id"
        }
    }

    if column_name not in allowed_columns.get(
        table_name,
        set()
    ):
        raise ValueError("Invalid migration column")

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
# DATABASE INITIALIZATION
# =========================================================

def initialize_database():
    """
    Initialize the NetWatch database.

    Uses CREATE TABLE IF NOT EXISTS and additive
    migrations to preserve existing records.
    """

    with get_connection() as connection:

        # -------------------------------------------------
        # DEVICES
        # -------------------------------------------------

        connection.execute(
            """
            CREATE TABLE IF NOT EXISTS devices (

                device_id TEXT PRIMARY KEY,

                device_name TEXT NOT NULL,

                device_token_hash TEXT NOT NULL UNIQUE,

                status TEXT NOT NULL DEFAULT 'ACTIVE'
                    CHECK(
                        status IN (
                            'ACTIVE',
                            'REVOKED',
                            'INACTIVE'
                        )
                    ),

                registered_at TEXT NOT NULL,

                last_seen TEXT

            )
            """
        )

        # -------------------------------------------------
        # DEVICE REPORTS
        # -------------------------------------------------

        connection.execute(
            """
            CREATE TABLE IF NOT EXISTS device_reports (

                report_id TEXT PRIMARY KEY,

                device_id TEXT NOT NULL,

                timestamp TEXT NOT NULL,

                received_connections INTEGER NOT NULL DEFAULT 0,

                stored_connections INTEGER NOT NULL DEFAULT 0,

                submission_id TEXT,

                FOREIGN KEY (device_id)
                    REFERENCES devices(device_id)

            )
            """
        )

        add_column_if_missing(
            connection,
            "device_reports",
            "submission_id",
            "TEXT"
        )

        # -------------------------------------------------
        # CONNECTION HISTORY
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

                device_id TEXT,

                report_id TEXT

            )
            """
        )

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

        add_column_if_missing(
            connection,
            "connection_history",
            "report_id",
            "TEXT"
        )

        # -------------------------------------------------
        # SECURITY EVENTS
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
        # INDEXES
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

        connection.execute(
            """
            CREATE INDEX IF NOT EXISTS
            idx_device_reports_device_timestamp

            ON device_reports(device_id, timestamp)
            """
        )

        connection.execute(
            """
            CREATE INDEX IF NOT EXISTS
            idx_connection_report_id

            ON connection_history(report_id)
            """
        )

        # -------------------------------------------------
        # IDEMPOTENCY INDEX
        # -------------------------------------------------

        connection.execute(
            """
            CREATE UNIQUE INDEX IF NOT EXISTS
            idx_device_reports_submission

            ON device_reports(
                device_id,
                submission_id
            )

            WHERE submission_id IS NOT NULL
            """
        )


# =========================================================
# DEVICE VALIDATION
# =========================================================

def validate_device_name(device_name):

    if not isinstance(device_name, str):
        raise ValueError("Invalid device name")

    device_name = device_name.strip()

    if (
        not device_name
        or len(device_name) > MAX_DEVICE_NAME_LENGTH
    ):
        raise ValueError("Invalid device name")

    return device_name


def validate_device_id(device_id):

    if not isinstance(device_id, str):
        return False

    try:

        parsed = uuid.UUID(device_id)

        return str(parsed) == device_id.lower()

    except (ValueError, AttributeError, TypeError):

        return False


def validate_submission_id(submission_id):
    """
    Validate a client-generated UUID submission ID.
    """

    if not isinstance(submission_id, str):
        return False

    try:

        parsed = uuid.UUID(submission_id)

        return str(parsed) == submission_id.lower()

    except (ValueError, AttributeError, TypeError):

        return False


# =========================================================
# DEVICE REGISTRATION
# =========================================================

def register_device(device_name):
    """
    Register a new monitoring device.

    Only the SHA-256 token hash is stored.
    The plaintext token is returned once.
    """

    device_name = validate_device_name(
        device_name
    )

    device_id = str(
        uuid.uuid4()
    )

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
    Authenticate an agent using its device token.

    Inactive and revoked devices are rejected.
    """

    if not isinstance(device_token, str):
        return None

    if (
        not device_token
        or len(device_token) > MAX_DEVICE_TOKEN_LENGTH
    ):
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
# DEVICE RETRIEVAL
# =========================================================

def get_device(device_id):

    if not validate_device_id(device_id):
        return None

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


# =========================================================
# DEVICE ACTIVITY
# =========================================================

def update_device_last_seen(device_id):

    if not validate_device_id(device_id):
        return False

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


# =========================================================
# DEVICE STATUS
# =========================================================

def update_device_status(device_id, status):

    allowed_statuses = {
        "ACTIVE",
        "INACTIVE",
        "REVOKED"
    }

    if not validate_device_id(device_id):
        return False

    if (
        not isinstance(status, str)
        or status not in allowed_statuses
    ):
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
# CONNECTION INSERTION
# =========================================================

def insert_connection(record):
    """
    Insert a legacy or individual connection observation.
    """

    if not isinstance(record, dict):
        raise ValueError("Invalid connection record")

    if not record.get("timestamp"):
        raise ValueError("Timestamp is required")

    device_id = record.get("device_id")

    if (
        device_id is not None
        and not validate_device_id(device_id)
    ):
        raise ValueError("Invalid device ID")

    risk_reasons = record.get(
        "risk_reasons",
        []
    )

    if not isinstance(risk_reasons, list):
        raise ValueError("Invalid risk reasons")

    with get_connection() as connection:

        if device_id is not None:

            device = connection.execute(
                """
                SELECT status

                FROM devices

                WHERE device_id = ?

                LIMIT 1
                """,
                (device_id,)
            ).fetchone()

            if (
                device is None
                or device["status"] != "ACTIVE"
            ):
                raise ValueError(
                    "Invalid or inactive device"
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
                device_id,
                report_id

            )

            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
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
                json.dumps(risk_reasons),
                record.get("traffic_type"),
                record.get("protocol"),
                device_id,
                record.get("report_id")
            )
        )


# =========================================================
# REPORT LOOKUP BY SUBMISSION ID
# =========================================================

def get_report_by_submission_id(
    device_id,
    submission_id
):
    """
    Retrieve a report using its device-scoped submission ID.
    """

    if not validate_device_id(device_id):
        return None

    if not validate_submission_id(submission_id):
        return None

    with get_connection() as connection:

        row = connection.execute(
            """
            SELECT
                report_id,
                device_id,
                timestamp,
                received_connections,
                stored_connections,
                submission_id

            FROM device_reports

            WHERE device_id = ?

            AND submission_id = ?

            LIMIT 1
            """,
            (
                device_id,
                submission_id
            )
        ).fetchone()

    if row is None:
        return None

    return dict(row)


# =========================================================
# ATOMIC DEVICE REPORT STORAGE
# =========================================================

def record_device_report(
    device_id,
    connections,
    submission_id=None,
    security_events=None
):
    """
    Atomically store:

        1. Device report.
        2. Connection observations.
        3. Security events.

    Supports idempotent submissions.

    A repeated submission from the same device using
    the same submission ID returns the existing report.

    Different devices may use the same submission ID.

    All database writes are committed together or
    rolled back together.
    """

    if not validate_device_id(device_id):
        raise ValueError("Invalid device ID")

    if not isinstance(connections, list):
        raise ValueError("Connections must be a list")

    if (
        submission_id is not None
        and not validate_submission_id(submission_id)
    ):
        raise ValueError("Invalid submission ID")

    if security_events is None:
        security_events = []

    if not isinstance(security_events, list):
        raise ValueError("Security events must be a list")

    received_connections = len(connections)

    # -----------------------------------------------------
    # VALIDATE CONNECTIONS BEFORE WRITING
    # -----------------------------------------------------

    for record in connections:

        if not isinstance(record, dict):
            raise ValueError("Invalid connection record")

        if not record.get("timestamp"):
            raise ValueError("Timestamp is required")

        risk_reasons = record.get(
            "risk_reasons",
            []
        )

        if not isinstance(risk_reasons, list):
            raise ValueError("Invalid risk reasons")

    # -----------------------------------------------------
    # VALIDATE SECURITY EVENTS BEFORE WRITING
    # -----------------------------------------------------

    for event in security_events:

        if not isinstance(event, dict):
            raise ValueError("Invalid security event")

        if not event.get("timestamp"):
            raise ValueError(
                "Security event timestamp is required"
            )

        risk_score = event.get(
            "risk_score",
            0
        )

        if (
            not isinstance(risk_score, (int, float))
            or isinstance(risk_score, bool)
            or risk_score < 0
            or risk_score > 100
        ):
            raise ValueError(
                "Invalid security event risk score"
            )

        if not isinstance(event.get("event_type"), str):
            raise ValueError("Invalid security event type")

        if not isinstance(event.get("severity"), str):
            raise ValueError("Invalid security event severity")

        event_status = event.get(
            "status",
            "NEW"
        )

        if event_status not in {
            "NEW",
            "ACKNOWLEDGED",
            "RESOLVED"
        }:
            raise ValueError("Invalid security event status")

    localhost_addresses = {
        "127.0.0.1",
        "::1",
        "localhost"
    }

    stored_connections = 0
    stored_security_events = 0

    # -----------------------------------------------------
    # SINGLE ATOMIC TRANSACTION
    # -----------------------------------------------------

    with get_connection() as connection:

        connection.execute(
            "BEGIN IMMEDIATE"
        )

        # -------------------------------------------------
        # 1. VERIFY DEVICE
        # -------------------------------------------------

        device = connection.execute(
            """
            SELECT status

            FROM devices

            WHERE device_id = ?

            LIMIT 1
            """,
            (device_id,)
        ).fetchone()

        if (
            device is None
            or device["status"] != "ACTIVE"
        ):
            raise ValueError(
                "Invalid or inactive device"
            )

        # -------------------------------------------------
        # 2. CHECK IDEMPOTENCY
        # -------------------------------------------------

        if submission_id is not None:

            existing_report = connection.execute(
                """
                SELECT
                    report_id,
                    device_id,
                    timestamp,
                    received_connections,
                    stored_connections,
                    submission_id

                FROM device_reports

                WHERE device_id = ?

                AND submission_id = ?

                LIMIT 1
                """,
                (
                    device_id,
                    submission_id
                )
            ).fetchone()

            if existing_report is not None:

                result = dict(existing_report)

                result["duplicate"] = True

                result["stored_security_events"] = 0

                return result

        # -------------------------------------------------
        # 3. CREATE REPORT
        # -------------------------------------------------

        report_id = str(
            uuid.uuid4()
        )

        timestamp = current_timestamp()

        connection.execute(
            """
            INSERT INTO device_reports (

                report_id,
                device_id,
                timestamp,
                received_connections,
                stored_connections,
                submission_id

            )

            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (
                report_id,
                device_id,
                timestamp,
                received_connections,
                0,
                submission_id
            )
        )

        # -------------------------------------------------
        # 4. STORE CONNECTIONS
        # -------------------------------------------------

        for record in connections:

            remote_ip = record.get(
                "remote_ip"
            )

            if remote_ip in localhost_addresses:
                continue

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
                    device_id,
                    report_id

                )

                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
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
                    json.dumps(
                        record.get("risk_reasons", [])
                    ),
                    record.get("traffic_type"),
                    record.get("protocol"),
                    device_id,
                    report_id
                )
            )

            stored_connections += 1

        # -------------------------------------------------
        # 5. UPDATE REPORT COUNTS
        # -------------------------------------------------

        connection.execute(
            """
            UPDATE device_reports

            SET stored_connections = ?

            WHERE report_id = ?
            """,
            (
                stored_connections,
                report_id
            )
        )

        # -------------------------------------------------
        # 6. STORE SECURITY EVENTS
        # -------------------------------------------------

        for event in security_events:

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
                    event["timestamp"],
                    event["event_type"],
                    event["severity"],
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

            stored_security_events += 1

    # -----------------------------------------------------
    # 7. RETURN RESULT
    # -----------------------------------------------------

    return {
        "report_id": report_id,
        "device_id": device_id,
        "timestamp": timestamp,
        "received_connections": received_connections,
        "stored_connections": stored_connections,
        "stored_security_events": stored_security_events,
        "submission_id": submission_id,
        "duplicate": False
    }


# =========================================================
# LATEST DEVICE REPORT
# =========================================================

def get_latest_device_report(device_id):
    """
    Retrieve the latest report for one device.

    Uses rowid ordering to handle reports created
    within the same second.
    """

    if not validate_device_id(device_id):
        return None

    with get_connection() as connection:

        row = connection.execute(
            """
            SELECT
                report_id,
                device_id,
                timestamp,
                received_connections,
                stored_connections,
                submission_id

            FROM device_reports

            WHERE device_id = ?

            ORDER BY rowid DESC

            LIMIT 1
            """,
            (device_id,)
        ).fetchone()

    if row is None:
        return None

    return dict(row)


# =========================================================
# LATEST REPORTS FOR ALL DEVICES
# =========================================================

def get_latest_device_reports():
    """
    Retrieve the latest report for every device
    that has submitted at least one report.
    """

    with get_connection() as connection:

        rows = connection.execute(
            """
            SELECT
                report_id,
                device_id,
                timestamp,
                received_connections,
                stored_connections,
                submission_id

            FROM device_reports AS reports

            WHERE rowid = (

                SELECT rowid

                FROM device_reports AS latest

                WHERE latest.device_id = reports.device_id

                ORDER BY rowid DESC

                LIMIT 1

            )

            ORDER BY rowid DESC
            """
        ).fetchall()

    return [
        dict(row)
        for row in rows
    ]


# =========================================================
# CONNECTIONS FOR A REPORT
# =========================================================

def get_connections_for_report(report_id):
    """
    Retrieve only connections belonging to one report.
    """

    if not isinstance(report_id, str) or not report_id:
        return []

    with get_connection() as connection:

        rows = connection.execute(
            """
            SELECT *

            FROM connection_history

            WHERE report_id = ?

            ORDER BY id ASC
            """,
            (report_id,)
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
# LATEST DEVICE SNAPSHOT
# =========================================================

def get_latest_device_snapshot(device_id):
    """
    Retrieve the latest report and its connections.
    """

    report = get_latest_device_report(
        device_id
    )

    if report is None:
        return None

    connections = get_connections_for_report(
        report["report_id"]
    )

    return {
        **report,
        "connections": connections
    }


# =========================================================
# ALL CONNECTION HISTORY
# =========================================================

def get_all_connections(device_id=None, remote_devices_only=False):
    """
    Retrieve connection history.

    device_id provided:
        Returns records belonging only to that device.

    remote_devices_only=True with no device_id:
        Returns records belonging to registered devices only.
        Excludes local-server records where device_id is NULL.

    Default behaviour:
        Preserves the original behaviour and returns all records.
    """

    if (
        device_id is not None
        and not validate_device_id(device_id)
    ):
        return []

    with get_connection() as connection:

        if device_id is not None:

            rows = connection.execute(
                """
                SELECT *
                FROM connection_history
                WHERE device_id = ?
                ORDER BY id ASC
                """,
                (device_id,)
            ).fetchall()

        elif remote_devices_only:

            rows = connection.execute(
                """
                SELECT *
                FROM connection_history
                WHERE device_id IS NOT NULL
                ORDER BY id ASC
                """
            ).fetchall()

        else:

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
                record.get("risk_reasons") or "[]"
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
    Insert an individual security event.

    Preserves the existing server-local event workflow.
    """

    if not isinstance(event, dict):
        raise ValueError("Invalid security event")

    if not event.get("timestamp"):
        raise ValueError("Timestamp is required")

    device_id = event.get("device_id")

    if (
        device_id is not None
        and not validate_device_id(device_id)
    ):
        raise ValueError("Invalid device ID")

    with get_connection() as connection:

        if device_id is not None:

            device = connection.execute(
                """
                SELECT status

                FROM devices

                WHERE device_id = ?

                LIMIT 1
                """,
                (device_id,)
            ).fetchone()

            if (
                device is None
                or device["status"] != "ACTIVE"
            ):
                raise ValueError(
                    "Invalid or inactive device"
                )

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

def get_all_security_events(device_id=None, remote_devices_only=False):
    """
    Retrieve security events.

    device_id provided:
        Returns events belonging only to that device.

    remote_devices_only=True with no device_id:
        Returns events belonging to registered devices only.
        Excludes local-server events where device_id is NULL.

    Default behaviour:
        Preserves the original behaviour and returns all events.
    """

    if (
        device_id is not None
        and not validate_device_id(device_id)
    ):
        return []

    with get_connection() as connection:

        if device_id is not None:

            rows = connection.execute(
                """
                SELECT *
                FROM security_events
                WHERE device_id = ?
                ORDER BY id ASC
                """,
                (device_id,)
            ).fetchall()

        elif remote_devices_only:

            rows = connection.execute(
                """
                SELECT *
                FROM security_events
                WHERE device_id IS NOT NULL
                ORDER BY id ASC
                """
            ).fetchall()

        else:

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
    status,
    device_id=None
):
    """
    Update security event status.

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

    if (
        not isinstance(event_id, int)
        or isinstance(event_id, bool)
        or event_id <= 0
    ):
        return False

    if (
        not isinstance(status, str)
        or status not in allowed_statuses
    ):
        raise ValueError(
            "Invalid security event status"
        )

    if (
        device_id is not None
        and not validate_device_id(device_id)
    ):
        return False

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
    """Retrieve an individual security event."""

    if (
        not isinstance(event_id, int)
        or isinstance(event_id, bool)
        or event_id <= 0
    ):
        return None

    if (
        device_id is not None
        and not validate_device_id(device_id)
    ):
        return None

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
