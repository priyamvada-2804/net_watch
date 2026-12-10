
import os
import uuid

from flask import Flask, render_template, jsonify, request

from backend.auth import (
    auth_bp,
    csrf_protect,
    login_required,
)

from backend.device_api import device_api

from backend.process_verification import verify_executable_signature
from backend.network_monitor import get_network_connections
from backend.protocol_monitor import count_protocols

from detection.risk_score import calculate_risk

from backend.geo_monitor import get_state_counts
from backend.bandwidth_monitor import get_bandwidth

from backend.history import (
    record_connections,
    get_connection_history,
)

from backend.baseline import (
    analyze_connection,
    classify_familiarity,
)

from backend.security_events import create_security_event

from backend.database import (
    get_all_devices,
    get_all_connections,
    get_all_security_events,
    update_security_event_status,
    get_latest_device_reports,
    get_latest_device_snapshot,
)

from backend.packet_service import (
    start_packet_service,
    get_current_packet_statistics,
)

from backend.packet_monitor import get_packet_statistics


# ============================================================
# APPLICATION CONFIGURATION
# ============================================================

BASE_DIR = os.path.dirname(
    os.path.dirname(os.path.abspath(__file__))
)

app = Flask(
    __name__,
    template_folder=os.path.join(BASE_DIR, "templates"),
    static_folder=os.path.join(BASE_DIR, "static"),
)

app.config["MAX_CONTENT_LENGTH"] = 1 * 1024 * 1024


# ============================================================
# ADMINISTRATOR SESSION SECURITY
# ============================================================

SECRET_KEY = os.environ.get("NETWATCH_SECRET_KEY")

if not SECRET_KEY:
    raise RuntimeError(
        "NETWATCH_SECRET_KEY is not configured."
    )

app.config["SECRET_KEY"] = SECRET_KEY

app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"

# Enable when HTTPS is configured.
app.config["SESSION_COOKIE_SECURE"] = False


# ============================================================
# BLUEPRINT REGISTRATION
# ============================================================

app.register_blueprint(auth_bp)
app.register_blueprint(device_api)


# ============================================================
# CSRF PROTECTION
# ============================================================

app.before_request(csrf_protect)


# ============================================================
# DEVICE ID VALIDATION
# ============================================================

def get_requested_device_id():

    device_id = request.args.get("device_id")

    if device_id is None or device_id == "":
        return None

    try:

        parsed_id = uuid.UUID(device_id)

        return str(parsed_id)

    except (ValueError, TypeError, AttributeError):

        raise ValueError(
            "Invalid device ID."
        )


# ============================================================
# DASHBOARD
# ============================================================

@app.route("/")
@login_required
def home():

    return render_template("index.html")


# ============================================================
# REGISTERED DEVICES
# ============================================================

@app.route("/api/devices")
@login_required
def devices():

    try:

        device_list = get_all_devices()

        return jsonify(device_list), 200

    except Exception:

        app.logger.exception(
            "Unable to retrieve registered devices."
        )

        return jsonify({
            "error": "Unable to retrieve registered devices."
        }), 500


# ============================================================
# ADMINISTRATOR: LATEST DEVICE REPORTS
# ============================================================

@app.route("/api/admin/latest-reports")
@login_required
def admin_latest_reports():

    try:

        device_id = get_requested_device_id()

        # Individual device snapshot.
        if device_id is not None:

            snapshot = get_latest_device_snapshot(
                device_id
            )

            if snapshot is None:

                return jsonify({
                    "reports": [],
                    "message": "This device has not submitted a report yet."
                }), 200

            return jsonify({
                "reports": [snapshot]
            }), 200

        # Latest report from every reporting device.
        reports = get_latest_device_reports()

        result = []

        for report in reports:

            snapshot = {
                **report,
                "connections": []
            }

            # Retrieve only connections belonging
            # to this particular report.
            from backend.database import get_connections_for_report

            snapshot["connections"] = (
                get_connections_for_report(
                    report["report_id"]
                )
            )

            result.append(snapshot)

        return jsonify({
            "reports": result
        }), 200

    except ValueError as error:

        return jsonify({
            "error": str(error)
        }), 400

    except Exception:

        app.logger.exception(
            "Unable to retrieve latest device reports."
        )

        return jsonify({
            "error": "Unable to retrieve latest device reports."
        }), 500


# ============================================================
# ADMINISTRATOR: DEVICE CONNECTIONS
# ============================================================

@app.route("/api/admin/connections")
@login_required
def admin_connections():

    try:

        device_id = get_requested_device_id()

        # All Devices: include only registered remote-device records.
        # Individual device: preserve the existing device-specific query.
        if device_id is None:
            connections = get_all_connections(
                remote_devices_only=True
            )
        else:
            connections = get_all_connections(
                device_id=device_id
            )

        return jsonify(connections), 200

    except ValueError as error:

        return jsonify({
            "error": str(error)
        }), 400

    except Exception:

        app.logger.exception(
            "Unable to retrieve administrator connections."
        )

        return jsonify({
            "error": "Unable to retrieve administrator connections."
        }), 500

# ============================================================
# ADMINISTRATOR: DEVICE HISTORY
# ============================================================

@app.route("/api/admin/history")
@login_required
def admin_history():

    try:

        device_id = get_requested_device_id()

        # All Devices: exclude legacy local-server history.
        # Individual device: retrieve only that device's history.
        if device_id is None:
            history_data = get_connection_history(
                remote_devices_only=True
            )
        else:
            history_data = get_connection_history(
                device_id=device_id
            )

        return jsonify(history_data), 200

    except ValueError as error:

        return jsonify({
            "error": str(error)
        }), 400

    except Exception:

        app.logger.exception(
            "Unable to retrieve administrator history."
        )

        return jsonify({
            "error": "Unable to retrieve administrator history."
        }), 500

# ============================================================
# ADMINISTRATOR: DEVICE SECURITY EVENTS
# ============================================================

@app.route("/api/admin/security-events")
@login_required
def admin_security_events():

    try:

        device_id = get_requested_device_id()

        # All Devices: include only events from registered remote devices.
        # Individual device: retrieve only that device's events.
        if device_id is None:
            events = get_all_security_events(
                remote_devices_only=True
            )
        else:
            events = get_all_security_events(
                device_id=device_id
            )

        return jsonify(events), 200

    except ValueError as error:

        return jsonify({
            "error": str(error)
        }), 400

    except Exception:

        app.logger.exception(
            "Unable to retrieve administrator security events."
        )

        return jsonify({
            "error": "Unable to retrieve administrator security events."
        }), 500

# ============================================================
# LIVE NETWORK CONNECTIONS - LOCAL SERVER
# ============================================================

@app.route("/api/connections")
@login_required
def connections():

    try:

        data = get_network_connections()

        if not isinstance(data, list):
            raise ValueError(
                "Network monitor returned invalid data."
            )

        history = get_connection_history()

        if not isinstance(history, list):
            history = []

        for connection in data:

            if not isinstance(connection, dict):
                continue

            # RISK CALCULATION

            try:

                risk = calculate_risk(
                    connection,
                    data,
                )

                connection["risk_score"] = risk["score"]

                connection["risk_level"] = risk["risk_level"]

                connection["risk_reasons"] = risk["reasons"]

            except Exception:

                app.logger.exception(
                    "Risk calculation failed."
                )

                connection["risk_score"] = 0
                connection["risk_level"] = "UNKNOWN"

                connection["risk_reasons"] = [
                    "Risk calculation failed"
                ]

            # EXECUTABLE SIGNATURE VERIFICATION

            executable_path = connection.get(
                "process_path"
            )

            if not executable_path:

                signature = {
                    "verified": False,
                    "status": "NOT_AVAILABLE",
                    "signer": None,
                }

            else:

                try:

                    signature = verify_executable_signature(
                        executable_path
                    )

                except Exception:

                    app.logger.exception(
                        "Executable signature verification failed."
                    )

                    signature = {
                        "verified": False,
                        "status": "ERROR",
                        "signer": None,
                    }

            connection["signature_verified"] = (
                signature["verified"]
            )

            connection["signature_status"] = (
                signature["status"]
            )

            connection["signature_signer"] = (
                signature["signer"]
            )

            # SECURITY EVENT CREATION

            try:

                create_security_event(connection)

            except Exception:

                app.logger.exception(
                    "Security event creation failed."
                )

            # BEHAVIOURAL ANALYSIS

            try:

                analysis = analyze_connection(
                    connection,
                    history,
                )

                connection["destination_frequency"] = (
                    analysis["destination_frequency"]
                )

                connection["process_destination_frequency"] = (
                    analysis["process_destination_frequency"]
                )

                connection["behavior"] = classify_familiarity(
                    connection,
                    history,
                )

            except Exception:

                app.logger.exception(
                    "Behavioural analysis failed."
                )

                connection["destination_frequency"] = 0

                connection["process_destination_frequency"] = 0

                connection["behavior"] = "NOT_APPLICABLE"

        # SAVE LOCAL SERVER HISTORY

        try:

            record_connections(data)

        except Exception:

            app.logger.exception(
                "Connection history recording failed."
            )

        return jsonify(data), 200

    except Exception:

        app.logger.exception(
            "Unable to retrieve network connections."
        )

        return jsonify({
            "error": "Unable to retrieve network connections."
        }), 500


# ============================================================
# CONNECTION HISTORY - LEGACY LOCAL VIEW
# ============================================================

@app.route("/api/history")
@login_required
def history():

    try:

        return jsonify(
            get_connection_history()
        ), 200

    except Exception:

        app.logger.exception(
            "Unable to retrieve connection history."
        )

        return jsonify({
            "error": "Unable to retrieve connection history."
        }), 500


# ============================================================
# SECURITY EVENTS - LEGACY GLOBAL VIEW
# ============================================================

@app.route("/api/security-events")
@login_required
def security_events():

    try:

        return jsonify(
            get_all_security_events()
        ), 200

    except Exception:

        app.logger.exception(
            "Unable to retrieve security events."
        )

        return jsonify({
            "error": "Unable to retrieve security events."
        }), 500


# ============================================================
# ACKNOWLEDGE SECURITY EVENT
# ============================================================

@app.route(
    "/api/security-events/<int:event_id>/acknowledge",
    methods=["POST"],
)
@login_required
def acknowledge_security_event(event_id):

    try:

        updated = update_security_event_status(
            event_id,
            "ACKNOWLEDGED",
        )

        if not updated:

            return jsonify({
                "error": "Security event not found."
            }), 404

        return jsonify({
            "success": True,
            "event_id": event_id,
            "status": "ACKNOWLEDGED",
        }), 200

    except Exception:

        app.logger.exception(
            "Unable to acknowledge security event."
        )

        return jsonify({
            "error": "Unable to acknowledge security event."
        }), 500


# ============================================================
# RESOLVE SECURITY EVENT
# ============================================================

@app.route(
    "/api/security-events/<int:event_id>/resolve",
    methods=["POST"],
)
@login_required
def resolve_security_event(event_id):

    try:

        updated = update_security_event_status(
            event_id,
            "RESOLVED",
        )

        if not updated:

            return jsonify({
                "error": "Security event not found."
            }), 404

        return jsonify({
            "success": True,
            "event_id": event_id,
            "status": "RESOLVED",
        }), 200

    except Exception:

        app.logger.exception(
            "Unable to resolve security event."
        )

        return jsonify({
            "error": "Unable to resolve security event."
        }), 500


# ============================================================
# PROTOCOL STATISTICS - LOCAL SERVER
# ============================================================

@app.route("/api/protocols")
@login_required
def protocols():

    try:

        return jsonify(
            count_protocols(20)
        ), 200

    except Exception:

        app.logger.exception(
            "Unable to retrieve protocol statistics."
        )

        return jsonify({
            "error": "Unable to retrieve protocol statistics."
        }), 500


# ============================================================
# NETWORK STATE STATISTICS - LOCAL SERVER
# ============================================================

@app.route("/api/states")
@login_required
def states():

    try:

        data = get_network_connections()

        return jsonify(
            get_state_counts(data)
        ), 200

    except Exception:

        app.logger.exception(
            "Unable to retrieve network state statistics."
        )

        return jsonify({
            "error": "Unable to retrieve network state statistics."
        }), 500


# ============================================================
# BANDWIDTH STATISTICS - LOCAL SERVER
# ============================================================

@app.route("/api/bandwidth")
@login_required
def bandwidth():

    try:

        return jsonify(
            get_bandwidth()
        ), 200

    except Exception:

        app.logger.exception(
            "Unable to retrieve bandwidth statistics."
        )

        return jsonify({
            "error": "Unable to retrieve bandwidth statistics."
        }), 500


# ============================================================
# PACKET STATISTICS - LOCAL SERVER
# ============================================================

@app.route("/api/packets")
@login_required
def packets():

    try:

        service_data = get_current_packet_statistics()

        monitor_data = get_packet_statistics()

        if not isinstance(service_data, dict):
            service_data = {}

        if not isinstance(monitor_data, dict):
            monitor_data = {}

        result = dict(service_data)

        result.update(monitor_data)

        result.setdefault(
            "recent_repeated_destinations",
            [],
        )

        return jsonify(result), 200

    except Exception:

        app.logger.exception(
            "Unable to retrieve packet statistics."
        )

        return jsonify({
            "error": "Unable to retrieve packet statistics."
        }), 500


# ============================================================
# APPLICATION ENTRY POINT
# ============================================================

if __name__ == "__main__":

    try:

        start_packet_service()

    except Exception:

        app.logger.exception(
            "Packet monitoring service failed to start."
        )

    app.run(
        host="127.0.0.1",
        port=5000,
        debug=True,
        use_reloader=False,
    )
