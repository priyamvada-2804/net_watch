import hmac
import ipaddress
import os
import uuid

from flask import Blueprint, request, jsonify, current_app

from backend.database import (
    register_device,
    authenticate_device,
    update_device_last_seen,
    current_timestamp,
)

from backend.history import (
    record_device_snapshot as record_connections,
    get_connection_history,
)

from backend.baseline import (
    analyze_connection,
    classify_familiarity,
)

from backend.security_events import (
    create_security_event,
    get_severity,
)

from detection.risk_score import calculate_risk


# ============================================================
# CONFIGURATION
# ============================================================

device_api = Blueprint("device_api", __name__)

MAX_CONNECTIONS = 500
MAX_DEVICE_TOKEN_LENGTH = 512
MAX_DEVICE_NAME_LENGTH = 100
MAX_PROCESS_NAME_LENGTH = 255
MAX_PROCESS_PATH_LENGTH = 2048
MAX_STATUS_LENGTH = 32


# ============================================================
# DEVICE REGISTRATION
# ============================================================

@device_api.route(
    "/api/agent/register",
    methods=["POST"]
)
def register_agent():
    """
    Register a new monitoring agent.

    Requires the administrator-controlled enrollment secret.

    A device token is generated and returned once.
    The database stores only its SHA-256 hash.
    """

    enrollment_secret = os.environ.get(
        "NETWATCH_ENROLLMENT_SECRET"
    )

    if not enrollment_secret:
        return jsonify({
            "error": "Device enrollment is not configured."
        }), 503

    supplied_secret = request.headers.get(
        "X-NetWatch-Enrollment-Secret",
        ""
    )

    if not isinstance(supplied_secret, str):
        return jsonify({
            "error": "Invalid enrollment credentials."
        }), 401

    if not hmac.compare_digest(
        enrollment_secret,
        supplied_secret
    ):
        return jsonify({
            "error": "Invalid enrollment credentials."
        }), 401

    if not request.is_json:
        return jsonify({
            "error": "JSON content type is required."
        }), 400

    data = request.get_json(silent=True)

    if not isinstance(data, dict):
        return jsonify({
            "error": "A valid JSON request is required."
        }), 400

    device_name = data.get("device_name")

    if not isinstance(device_name, str):
        return jsonify({
            "error": "Device name is required."
        }), 400

    device_name = device_name.strip()

    if (
        not device_name
        or len(device_name) > MAX_DEVICE_NAME_LENGTH
    ):
        return jsonify({
            "error": "Invalid device name."
        }), 400

    try:
        device = register_device(device_name)

        return jsonify({
            "success": True,
            "device": device
        }), 201

    except ValueError as error:
        return jsonify({
            "error": str(error)
        }), 400

    except Exception:
        current_app.logger.exception(
            "Device registration failed."
        )

        return jsonify({
            "error": "Device registration failed."
        }), 500


# ============================================================
# DEVICE AUTHENTICATION
# ============================================================

def get_authenticated_device():
    """
    Authenticate the monitoring agent using a Bearer token.

    Device identity is obtained from the database.
    A device ID supplied in JSON is never trusted.
    """

    authorization = request.headers.get(
        "Authorization",
        ""
    )

    if not isinstance(authorization, str):
        return None

    parts = authorization.split()

    if (
        len(parts) != 2
        or parts[0].lower() != "bearer"
    ):
        return None

    device_token = parts[1]

    if (
        not device_token
        or len(device_token) > MAX_DEVICE_TOKEN_LENGTH
    ):
        return None

    device = authenticate_device(device_token)

    if device is None:
        return None

    if device.get("status") != "ACTIVE":
        return None

    return device


# ============================================================
# VERIFY DEVICE IDENTITY
# ============================================================

@device_api.route(
    "/api/agent/me",
    methods=["GET"]
)
def agent_identity():
    """
    Return the identity of the authenticated monitoring agent.
    """

    try:
        device = get_authenticated_device()

        if device is None:
            return jsonify({
                "error": "Invalid or inactive device credentials."
            }), 401

        updated = update_device_last_seen(
            device["device_id"]
        )

        if not updated:
            return jsonify({
                "error": "Device is no longer active."
            }), 401

        return jsonify({
            "authenticated": True,
            "device": {
                "device_id": device["device_id"],
                "device_name": device["device_name"],
                "status": device["status"]
            }
        }), 200

    except Exception:
        current_app.logger.exception(
            "Device authentication failed."
        )

        return jsonify({
            "error": "Device authentication failed."
        }), 500


# ============================================================
# SERVER-SIDE TRAFFIC CLASSIFICATION
# ============================================================

def classify_server_traffic(remote_ip):
    """
    Classify an IP address using server-side validation.

    LOCAL:
        Loopback address.

    PRIVATE:
        Private network address.

    UNKNOWN:
        Link-local, reserved, multicast or unspecified.

    EXTERNAL:
        Globally routable address.
    """

    try:
        address = ipaddress.ip_address(remote_ip)

    except (ValueError, TypeError):
        raise ValueError(
            "Invalid remote IP address."
        )

    if address.is_loopback:
        return "LOCAL"

    if address.is_private:
        return "PRIVATE"

    if (
        address.is_link_local
        or address.is_unspecified
        or address.is_multicast
        or address.is_reserved
        or not address.is_global
    ):
        return "UNKNOWN"

    return "EXTERNAL"


# ============================================================
# CONNECTION VALIDATION
# ============================================================

def validate_connection(connection):
    """
    Validate and rebuild an agent-submitted connection.

    Only explicitly approved fields are accepted.

    Agent-supplied risk and device identity fields
    are ignored and calculated by the server.
    """

    if not isinstance(connection, dict):
        raise ValueError(
            "Each connection must be an object."
        )

    # --------------------------------------------------------
    # REMOTE IP
    # --------------------------------------------------------

    remote_ip = connection.get("remote_ip")

    if not isinstance(remote_ip, str):
        raise ValueError(
            "Remote IP is required."
        )

    try:
        remote_ip = str(
            ipaddress.ip_address(remote_ip)
        )

    except ValueError:
        raise ValueError(
            "Invalid remote IP address."
        )

    # --------------------------------------------------------
    # REMOTE PORT
    # --------------------------------------------------------

    remote_port = connection.get("remote_port")

    if (
        not isinstance(remote_port, int)
        or isinstance(remote_port, bool)
        or not 1 <= remote_port <= 65535
    ):
        raise ValueError(
            "Invalid remote port."
        )

    # --------------------------------------------------------
    # LOCAL PORT
    # --------------------------------------------------------

    local_port = connection.get("local_port")

    if local_port is not None:
        if (
            not isinstance(local_port, int)
            or isinstance(local_port, bool)
            or not 0 <= local_port <= 65535
        ):
            raise ValueError(
                "Invalid local port."
            )

    # --------------------------------------------------------
    # LOCAL IP
    # --------------------------------------------------------

    local_ip = connection.get("local_ip")

    if local_ip is not None:
        if not isinstance(local_ip, str):
            raise ValueError(
                "Invalid local IP."
            )

        try:
            local_ip = str(
                ipaddress.ip_address(local_ip)
            )

        except ValueError:
            raise ValueError(
                "Invalid local IP."
            )

    # --------------------------------------------------------
    # PROTOCOL
    # --------------------------------------------------------

    protocol = connection.get("protocol")

    if not isinstance(protocol, str):
        raise ValueError(
            "Invalid network protocol."
        )

    protocol = protocol.upper()

    if protocol not in {"TCP", "UDP"}:
        raise ValueError(
            "Invalid network protocol."
        )

    # --------------------------------------------------------
    # CONNECTION STATUS
    # --------------------------------------------------------

    status = connection.get("status")

    if status is None:
        status = "UNKNOWN"

    if (
        not isinstance(status, str)
        or not status
        or len(status) > MAX_STATUS_LENGTH
    ):
        raise ValueError(
            "Invalid connection status."
        )

    status = status.upper()

    # --------------------------------------------------------
    # PROCESS ID
    # --------------------------------------------------------

    pid = connection.get("pid")

    if pid is not None:
        if (
            not isinstance(pid, int)
            or isinstance(pid, bool)
            or pid < 0
        ):
            raise ValueError(
                "Invalid process ID."
            )

    # --------------------------------------------------------
    # PROCESS NAME
    # --------------------------------------------------------

    process_name = connection.get("process_name")

    if process_name is not None:
        if (
            not isinstance(process_name, str)
            or len(process_name) > MAX_PROCESS_NAME_LENGTH
        ):
            raise ValueError(
                "Invalid process name."
            )

    # --------------------------------------------------------
    # PROCESS PATH
    # --------------------------------------------------------

    process_path = connection.get("process_path")

    if process_path is None:
        process_path = connection.get("executable_path")

    if process_path is not None:
        if (
            not isinstance(process_path, str)
            or len(process_path) > MAX_PROCESS_PATH_LENGTH
        ):
            raise ValueError(
                "Invalid process path."
            )

    # --------------------------------------------------------
    # SERVER-SIDE TRAFFIC CLASSIFICATION
    # --------------------------------------------------------

    traffic_type = classify_server_traffic(
        remote_ip
    )

    # --------------------------------------------------------
    # RETURN APPROVED FIELDS ONLY
    # --------------------------------------------------------

    return {
        "local_ip": local_ip,
        "local_port": local_port,
        "remote_ip": remote_ip,
        "remote_port": remote_port,
        "status": status,
        "protocol": protocol,
        "pid": pid,
        "process_name": process_name,
        "process_path": process_path,
        "traffic_type": traffic_type
    }


# ============================================================
# SUBMISSION ID VALIDATION
# ============================================================

def validate_submission_id(submission_id):
    """
    Validate the optional client-generated submission UUID.

    The same ID must be reused when retrying the same report.
    """

    if submission_id is None:
        return None

    if not isinstance(submission_id, str):
        raise ValueError(
            "Invalid submission ID."
        )

    try:
        parsed_id = uuid.UUID(submission_id)

    except (ValueError, TypeError, AttributeError):
        raise ValueError(
            "Invalid submission ID. A UUID is required."
        )

    if str(parsed_id) != submission_id.lower():
        raise ValueError(
            "Invalid submission ID. A UUID is required."
        )

    return str(parsed_id)


# ============================================================
# SECURITY EVENT PREPARATION
# ============================================================

def build_security_events(connections, device_id):
    """
    Build security event records from server-calculated risks.

    Events are passed to the database with the report so
    that both are stored in the same transaction.
    """

    events = []

    for connection in connections:

        risk_score = connection["risk_score"]

        if risk_score < 20:
            continue

        reasons = connection.get(
            "risk_reasons",
            []
        )

        event = {
            "timestamp": current_timestamp(),
            "event_type": "NETWORK_ANOMALY",
            "severity": get_severity(risk_score),
            "risk_score": risk_score,
            "remote_ip": connection["remote_ip"],
            "remote_port": connection["remote_port"],
            "process_name": connection.get("process_name"),
            "process_path": connection.get("process_path"),
            "pid": connection.get("pid"),
            "description": "; ".join(
                str(reason)
                for reason in reasons
            ),
            "status": "NEW",
            "device_id": device_id
        }

        events.append(event)

    return events


# ============================================================
# AGENT CONNECTION SUBMISSION
# ============================================================

@device_api.route(
    "/api/agent/connections",
    methods=["POST"]
)
def submit_connections():
    """
    Receive network observations from an authenticated agent.

    Each successful submission creates a device report,
    including submissions containing zero connections.

    New agents can supply a submission UUID to make retries
    idempotent.

    Reports, connections and security events are stored
    atomically by the database layer.
    """

    try:

        # ----------------------------------------------------
        # 1. DEVICE AUTHENTICATION
        # ----------------------------------------------------

        device = get_authenticated_device()

        if device is None:
            return jsonify({
                "error": "Invalid or inactive device credentials."
            }), 401

        device_id = device["device_id"]

        # ----------------------------------------------------
        # 2. REQUEST VALIDATION
        # ----------------------------------------------------

        if not request.is_json:
            return jsonify({
                "error": "JSON content type is required."
            }), 400

        data = request.get_json(silent=True)

        if not isinstance(data, dict):
            return jsonify({
                "error": "Invalid request body."
            }), 400

        submitted_connections = data.get("connections")

        if not isinstance(submitted_connections, list):
            return jsonify({
                "error": "Connections must be a list."
            }), 400

        if len(submitted_connections) > MAX_CONNECTIONS:
            return jsonify({
                "error": "Too many connections in one request."
            }), 400

        # ----------------------------------------------------
        # 3. SUBMISSION ID VALIDATION
        # ----------------------------------------------------

        submission_id = validate_submission_id(
            data.get("submission_id")
        )

        # ----------------------------------------------------
        # 4. CONNECTION VALIDATION
        # ----------------------------------------------------

        connections = []

        for item in submitted_connections:

            validated_connection = validate_connection(
                item
            )

            connections.append(validated_connection)

        # ----------------------------------------------------
        # 5. DEVICE-SPECIFIC HISTORY
        # ----------------------------------------------------

        history = get_connection_history(
            device_id=device_id
        )

        # ----------------------------------------------------
        # 6. SERVER-SIDE RISK CALCULATION
        # ----------------------------------------------------

        for connection in connections:

            risk = calculate_risk(
                connection,
                connections
            )

            connection["risk_score"] = risk["score"]

            connection["risk_level"] = risk["risk_level"]

            connection["risk_reasons"] = risk["reasons"]

            # -----------------------------------------------
            # BEHAVIOURAL ANALYSIS
            # -----------------------------------------------

            behaviour = analyze_connection(
                connection,
                history
            )

            connection["destination_frequency"] = (
                behaviour["destination_frequency"]
            )

            connection["process_destination_frequency"] = (
                behaviour["process_destination_frequency"]
            )

            connection["familiarity"] = classify_familiarity(
                connection,
                history
            )

        # ----------------------------------------------------
        # 7. PREPARE SECURITY EVENTS
        # ----------------------------------------------------

        security_events = build_security_events(
            connections,
            device_id
        )

        # ----------------------------------------------------
        # 8. STORE COMPLETE DEVICE SNAPSHOT
        # ----------------------------------------------------

        if submission_id is not None:

            # New agents use atomic, idempotent storage.

            report = record_connections(
                connections,
                device_id=device_id,
                submission_id=submission_id,
                security_events=security_events
            )

        else:

            # Backward compatibility for older agents.

            report = record_connections(
                connections,
                device_id=device_id
            )

            # Preserve the original security-event path
            # for legacy submissions.

            for connection in connections:

                if connection["risk_score"] >= 20:

                    create_security_event(
                        connection,
                        device_id=device_id
                    )

        # ----------------------------------------------------
        # 9. UPDATE DEVICE ACTIVITY
        # ----------------------------------------------------

        updated = update_device_last_seen(
            device_id
        )

        if not updated:
            return jsonify({
                "error": "Device is no longer active."
            }), 401

        # ----------------------------------------------------
        # 10. BUILD RESPONSE COUNTS
        # ----------------------------------------------------

        if isinstance(report, dict):

            stored_connections = report.get(
                "stored_connections",
                0
            )

            received_connections = report.get(
                "received_connections",
                len(connections)
            )

            stored_security_events = report.get(
                "stored_security_events",
                len(security_events)
            )

            report_id = report.get(
                "report_id"
            )

            duplicate = report.get(
                "duplicate",
                False
            )

        else:

            # Compatibility fallback for older test mocks.

            stored_connections = sum(
                1
                for connection in connections
                if not ipaddress.ip_address(
                    connection["remote_ip"]
                ).is_loopback
            )

            received_connections = len(connections)

            stored_security_events = len(security_events)

            report_id = None

            duplicate = False

        # ----------------------------------------------------
        # 11. RESPONSE
        # ----------------------------------------------------

        return jsonify({

            "success": True,

            "message": (
                "Network connections received successfully."
            ),

            "device": {
                "device_id": device_id,
                "device_name": device["device_name"]
            },

            "report_id": report_id,

            "submission_id": submission_id,

            "duplicate": duplicate,

            "received_connections": received_connections,

            "stored_connections": stored_connections,

            "stored_security_events": stored_security_events

        }), 200

    except ValueError as error:

        return jsonify({
            "error": str(error)
        }), 400

    except Exception:

        current_app.logger.exception(
            "Agent connection submission failed."
        )

        return jsonify({
            "success": False,
            "error": "Connection submission failed."
        }), 500
