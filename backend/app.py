from flask import Flask, render_template, jsonify
import os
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
    get_all_security_events,
    update_security_event_status,
)
from backend.packet_service import (
    start_packet_service,
    get_current_packet_statistics,
)
from backend.packet_monitor import get_packet_statistics


# ============================================================
# Application configuration
# ============================================================

BASE_DIR = os.path.dirname(
    os.path.dirname(os.path.abspath(__file__))
)

app = Flask(
    __name__,
    template_folder=os.path.join(BASE_DIR, "templates"),
    static_folder=os.path.join(BASE_DIR, "static"),
)


# ============================================================
# Dashboard
# ============================================================

@app.route("/")
def home():
    return render_template("index.html")


# ============================================================
# Live network connections
# ============================================================

@app.route("/api/connections")
def connections():
    try:
        data = get_network_connections()

        if not isinstance(data, list):
            app.logger.error(
                "Network monitor did not return a list."
            )
            return jsonify({
                "error": "Invalid network connection data."
            }), 500

        history = get_connection_history()

        if not isinstance(history, list):
            history = []

        # Calculate risk using the complete connection list.
        for connection in data:
            if not isinstance(connection, dict):
                continue

            try:
                risk = calculate_risk(connection, data)

                connection["risk_score"] = risk["score"]
                connection["risk_level"] = risk["risk_level"]
                connection["risk_reasons"] = risk["reasons"]

            except Exception:
                app.logger.exception(
                    "Risk calculation failed for a connection."
                )

                connection["risk_score"] = 0
                connection["risk_level"] = "UNKNOWN"
                connection["risk_reasons"] = [
                    "Risk calculation failed"
                ]

            # Verify the executable's digital signature.
            executable_path = connection.get("process_path")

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

            connection["signature_verified"] = signature["verified"]
            connection["signature_status"] = signature["status"]
            connection["signature_signer"] = signature["signer"]

            # Record security events.
            try:
                create_security_event(connection)
            except Exception:
                app.logger.exception(
                    "Failed to create a security event."
                )

            # Analyse connection history.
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
                    "Connection history analysis failed."
                )

                connection["destination_frequency"] = 0
                connection["process_destination_frequency"] = 0
                connection["behavior"] = "NOT_APPLICABLE"

        # Save the current connection snapshot.
        try:
            record_connections(data)
        except Exception:
            app.logger.exception(
                "Failed to record connection history."
            )

        return jsonify(data), 200

    except Exception:
        app.logger.exception(
            "Unable to retrieve network connections."
        )
        return jsonify({
            "error": "Unable to retrieve network connections. "
                     "Check the Flask terminal for details."
        }), 500


# ============================================================
# Connection history
# ============================================================

@app.route("/api/history")
def history():
    try:
        return jsonify(get_connection_history()), 200
    except Exception:
        app.logger.exception(
            "Unable to retrieve connection history."
        )
        return jsonify({
            "error": "Unable to retrieve connection history."
        }), 500


# ============================================================
# Persistent security events
# ============================================================

@app.route("/api/security-events")
def security_events():
    try:
        return jsonify(get_all_security_events()), 200
    except Exception:
        app.logger.exception(
            "Unable to retrieve security events."
        )
        return jsonify({
            "error": "Unable to retrieve security events."
        }), 500


# ============================================================
# Acknowledge security event
# ============================================================

@app.route(
    "/api/security-events/<int:event_id>/acknowledge",
    methods=["POST"],
)
def acknowledge_security_event(event_id):
    try:
        updated = update_security_event_status(
            event_id,
            "ACKNOWLEDGED",
        )

        if not updated:
            return jsonify({
                "error": "Security event not found",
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
# Resolve security event
# ============================================================

@app.route(
    "/api/security-events/<int:event_id>/resolve",
    methods=["POST"],
)
def resolve_security_event(event_id):
    try:
        updated = update_security_event_status(
            event_id,
            "RESOLVED",
        )

        if not updated:
            return jsonify({
                "error": "Security event not found",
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
# Protocol statistics
# ============================================================

@app.route("/api/protocols")
def protocols():
    try:
        return jsonify(count_protocols(20)), 200
    except Exception:
        app.logger.exception(
            "Unable to retrieve protocol statistics."
        )
        return jsonify({
            "error": "Unable to retrieve protocol statistics."
        }), 500


# ============================================================
# Network state statistics
# ============================================================

@app.route("/api/states")
def states():
    try:
        data = get_network_connections()
        return jsonify(get_state_counts(data)), 200
    except Exception:
        app.logger.exception(
            "Unable to retrieve network state statistics."
        )
        return jsonify({
            "error": "Unable to retrieve network state statistics."
        }), 500


# ============================================================
# Bandwidth statistics
# ============================================================

@app.route("/api/bandwidth")
def bandwidth():
    try:
        return jsonify(get_bandwidth()), 200
    except Exception:
        app.logger.exception(
            "Unable to retrieve bandwidth statistics."
        )
        return jsonify({
            "error": "Unable to retrieve bandwidth statistics."
        }), 500


# ============================================================
# Packet statistics
# ============================================================

@app.route("/api/packets")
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
            "error": "Unable to retrieve packet statistics. "
                     "Check the Flask terminal for details."
        }), 500


# ============================================================
# Application entry point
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