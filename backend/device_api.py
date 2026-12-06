import hmac
import ipaddress
import os

from flask import Blueprint, request, jsonify, current_app

from backend.database import (
    register_device,
    authenticate_device,
    update_device_last_seen,
)

from backend.history import (
    record_connections,
    get_connection_history,
)

from backend.baseline import (
    analyze_connection,
    classify_familiarity,
)

from backend.security_events import create_security_event

from detection.risk_score import calculate_risk


device_api = Blueprint("device_api", __name__)

MAX_CONNECTIONS = 500


# ============================================================
# DEVICE REGISTRATION
# ============================================================

@device_api.route("/api/agent/register", methods=["POST"])
def register_agent():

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

    authorization = request.headers.get(
        "Authorization",
        ""
    )

    parts = authorization.split()

    if (
        len(parts) != 2
        or parts[0].lower() != "bearer"
    ):
        return None

    device_token = parts[1]

    if not device_token or len(device_token) > 512:
        return None

    device = authenticate_device(device_token)

    if device is None:
        return None

    return device


# ============================================================
# VERIFY DEVICE IDENTITY
# ============================================================

@device_api.route("/api/agent/me", methods=["GET"])
def agent_identity():

    try:

        device = get_authenticated_device()

        if device is None:
            return jsonify({
                "error": "Invalid or inactive device credentials."
            }), 401

        update_device_last_seen(
            device["device_id"]
        )

        return jsonify({
            "authenticated": True,
            "device": device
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

    try:
        address = ipaddress.ip_address(remote_ip)

    except ValueError:
        raise ValueError("Invalid remote IP address.")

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

    if not isinstance(connection, dict):
        raise ValueError("Each connection must be an object.")

    remote_ip = connection.get("remote_ip")

    if not isinstance(remote_ip, str):
        raise ValueError("Remote IP is required.")

    try:
        remote_ip = str(
            ipaddress.ip_address(remote_ip)
        )
    except ValueError:
        raise ValueError("Invalid remote IP address.")

    remote_port = connection.get("remote_port")

    if (
        not isinstance(remote_port, int)
        or isinstance(remote_port, bool)
        or not 1 <= remote_port <= 65535
    ):
        raise ValueError("Invalid remote port.")

    local_port = connection.get("local_port")

    if local_port is not None:

        if (
            not isinstance(local_port, int)
            or isinstance(local_port, bool)
            or not 0 <= local_port <= 65535
        ):
            raise ValueError("Invalid local port.")

    local_ip = connection.get("local_ip")

    if local_ip is not None:

        if not isinstance(local_ip, str):
            raise ValueError("Invalid local IP.")

        try:
            local_ip = str(
                ipaddress.ip_address(local_ip)
            )
        except ValueError:
            raise ValueError("Invalid local IP.")

    protocol = str(
        connection.get("protocol") or ""
    ).upper()

    if protocol not in {"TCP", "UDP"}:
        raise ValueError("Invalid network protocol.")

    status = str(
        connection.get("status") or "UNKNOWN"
    ).upper()

    if len(status) > 32:
        raise ValueError("Invalid connection status.")

    pid = connection.get("pid")

    if pid is not None:

        if (
            not isinstance(pid, int)
            or isinstance(pid, bool)
            or pid < 0
        ):
            raise ValueError("Invalid process ID.")

    process_name = connection.get("process_name")

    if process_name is not None:

        if (
            not isinstance(process_name, str)
            or len(process_name) > 255
        ):
            raise ValueError("Invalid process name.")

    process_path = connection.get("process_path")

    if process_path is None:
        process_path = connection.get("executable_path")

    if process_path is not None:

        if (
            not isinstance(process_path, str)
            or len(process_path) > 2048
        ):
            raise ValueError("Invalid process path.")

    # Rebuild the record using only approved fields.
    # Agent-submitted risk scores, device IDs and traffic
    # classifications are deliberately ignored.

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
        "traffic_type": classify_server_traffic(remote_ip),
    }


# ============================================================
# AGENT CONNECTION SUBMISSION
# ============================================================

@device_api.route(
    "/api/agent/connections",
    methods=["POST"]
)
def submit_connections():

    try:

        # ----------------------------------------------------
        # 1. Authenticate device
        # ----------------------------------------------------

        device = get_authenticated_device()

        if device is None:
            return jsonify({
                "error": "Invalid or inactive device credentials."
            }), 401

        device_id = device["device_id"]

        # ----------------------------------------------------
        # 2. Validate request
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
        # 3. Validate and rebuild every connection
        # ----------------------------------------------------

        connections = []

        for item in submitted_connections:

            connection = validate_connection(item)

            connections.append(connection)

        # ----------------------------------------------------
        # 4. Retrieve this device's own history
        # ----------------------------------------------------

        history = get_connection_history(
            device_id=device_id
        )

        # ----------------------------------------------------
        # 5. Calculate risk and behavioural analysis
        # ----------------------------------------------------

        for connection in connections:

            risk = calculate_risk(
                connection,
                connections
            )

            connection["risk_score"] = risk["score"]

            connection["risk_level"] = risk["risk_level"]

            connection["risk_reasons"] = risk["reasons"]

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
        # 6. Store connections under authenticated device ID
        # ----------------------------------------------------

        record_connections(
            connections,
            device_id=device_id
        )

        # ----------------------------------------------------
        # 7. Generate security events
        # ----------------------------------------------------

        for connection in connections:

            if connection["risk_score"] >= 20:

                create_security_event(
                    connection,
                    device_id=device_id
                )

        # ----------------------------------------------------
        # 8. Update device activity
        # ----------------------------------------------------

        update_device_last_seen(
            device_id
        )

        # ----------------------------------------------------
        # 9. Return response
        # ----------------------------------------------------

        return jsonify({

            "success": True,

            "message": "Network connections received successfully.",

            "device": {
                "device_id": device_id,
                "device_name": device["device_name"]
            },

            "received_connections": len(connections),

            "stored_connections": sum(
                1 for connection in connections
                if connection["remote_ip"] not in {
                    "127.0.0.1",
                    "::1",
                    "localhost"
                }
            )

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
            "error": "Connection submission failed."
        }), 500