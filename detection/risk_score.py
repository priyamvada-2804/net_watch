
# ============================================================
# NetWatch Risk Scoring Engine
# ============================================================
#
# This module combines detection rules and calculates a
# numerical risk score for network connections.
#
# Design goals:
#   1. Avoid false positives from normal web traffic.
#   2. Do not treat repeated connections alone as a threat.
#   3. Preserve external unusual-port detection.
#   4. Treat missing process information as uncertainty.
#   5. Avoid scoring ordinary TCP connection-closing states
#      as suspicious without additional evidence.
#
# Risk levels:
#   0-19:   NORMAL
#   20-39:  SUSPICIOUS
#   40-69:  THREAT
#   70+:    HIGH
# ============================================================

from detection.rules import (
    check_unusual_port,
    check_repeated_destination,
    check_known_process,
    check_unknown_process,
    check_repeated_external_destination,
    check_normal_web_connection,
    check_process_port_anomaly,
    check_unknown_external_process,
    check_combined_anomaly,
)


def calculate_risk(connection, connections=None):
    """
    Calculate the risk score for one network connection.

    Scoring:
        Unusual port + known process:          +30
        Unusual port + unknown process:        +40
        Private + missing process information: +20
        CLOSE_WAIT:                            +10
        TIME_WAIT:                             +20, when applicable
        Repeated suspicious destination:       +20
        Repeated external destination:          +10

    Repeated destinations do not independently increase risk.
    A repeated-destination score requires an additional
    suspicious indicator.

    Returns:
        {
            "score": int,
            "risk_level": str,
            "reasons": list
        }
    """

    if connections is None:
        connections = [connection]

    score = 0
    reasons = []

    remote_ip = connection.get("remote_ip")
    remote_port = connection.get("remote_port")
    status = str(connection.get("status") or "").upper()
    process_id = connection.get("pid")
    traffic_type = str(
        connection.get("traffic_type") or ""
    ).upper()
    process_name = connection.get("process_name")

    is_private_traffic = traffic_type == "PRIVATE"

    # --------------------------------------------------------
    # 1. Localhost connections are normal.
    # --------------------------------------------------------

    if remote_ip in ("127.0.0.1", "::1", "localhost"):
        return {
            "score": 0,
            "risk_level": "NORMAL",
            "reasons": [],
        }

    # --------------------------------------------------------
    # 2. NetWatch internal connections are normal.
    # --------------------------------------------------------

    if traffic_type == "NETWATCH_INTERNAL":
        return {
            "score": 0,
            "risk_level": "NORMAL",
            "reasons": [],
        }

    # --------------------------------------------------------
    # 3. Identify common system and web connections.
    # --------------------------------------------------------

    normal_web_system_connection = (
        remote_port in (53, 80, 443)
        and process_id == 0
    )

    normal_known_web_connection = (
        check_normal_web_connection(connection)
    )

    is_known_process = check_known_process(connection)
    is_unknown_process = check_unknown_process(connection)

    unusual_port = check_unusual_port(connection)

    process_port_anomaly = (
        check_process_port_anomaly(connection)
    )

    unknown_external_process = (
        check_unknown_external_process(connection)
    )

    combined_anomaly = (
        check_combined_anomaly(connection, connections)
    )

    # A connection to a common web port from a recognized
    # application is not suspicious merely because it repeats.
    normal_known_web_traffic = (
        normal_known_web_connection
        and not unusual_port
    )

    # --------------------------------------------------------
    # 4. Unusual remote port.
    # --------------------------------------------------------

    if unusual_port:

        if is_known_process:
            score += 30
            reasons.append("Unusual remote port")

        elif is_unknown_process:

            if is_private_traffic and not process_name:
                # Missing process information is uncertainty.
                # It is not proof of malicious activity.
                score += 20
                reasons.append(
                    "Process information unavailable"
                )
            else:
                # Preserve existing external detection behavior.
                score += 40

            reasons.append("Unusual remote port")

    # --------------------------------------------------------
    # 5. Process / port anomaly.
    # --------------------------------------------------------

    if process_port_anomaly and unusual_port:
        reasons.append("Process using unusual port")

    # --------------------------------------------------------
    # 6. Unknown external process.
    # --------------------------------------------------------

    if unknown_external_process and unusual_port:
        reasons.append("Unknown external process")

    # --------------------------------------------------------
    # 7. Connection state.
    # --------------------------------------------------------

    if status == "CLOSE_WAIT":
        score += 10
        reasons.append("Connection in CLOSE_WAIT state")

    elif status == "TIME_WAIT":

        # TIME_WAIT is a normal TCP closing state.
        # Do not penalize private or ordinary system web
        # connections just because they are closing.
        if (
            not normal_web_system_connection
            and not is_private_traffic
            and not normal_known_web_traffic
        ):
            score += 20
            reasons.append("Connection in TIME_WAIT state")

    # --------------------------------------------------------
    # 8. Repeated destination.
    # --------------------------------------------------------

    repeated_destination = check_repeated_destination(
        connection,
        connections,
    )

    if repeated_destination:

        # Repetition alone is common with cloud services,
        # browsers, messaging applications, and system tools.
        #
        # Require another suspicious indicator before scoring
        # a repeated destination.
        suspicious_signal = (
            unusual_port
            or is_unknown_process
            or status == "CLOSE_WAIT"
        )

        # Do not penalize recognized applications using
        # ordinary web ports solely for repeated connections.
        ordinary_known_web_traffic = (
            is_known_process
            and not unusual_port
        )

        if (
            not normal_web_system_connection
            and not ordinary_known_web_traffic
            and suspicious_signal
        ):
            score += 20
            reasons.append("Repeated destination")

    # --------------------------------------------------------
    # 9. Repeated external destination.
    # --------------------------------------------------------

    repeated_external_destination = (
        check_repeated_external_destination(
            connection,
            connections,
        )
    )

    # Repeated external traffic on an unusual port can add
    # context, but ordinary HTTPS traffic is not affected
    # by this rule because the existing detection helper
    # checks for an unusual port.
    if repeated_external_destination and unusual_port:
        score += 10
        reasons.append("Repeated external destination")

    # --------------------------------------------------------
    # 10. Multiple suspicious indicators.
    # --------------------------------------------------------

    # This is an explanation only; it adds no points.
    if (
        combined_anomaly
        and "Multiple suspicious indicators" not in reasons
    ):
        reasons.append("Multiple suspicious indicators")

    # --------------------------------------------------------
    # 11. Remove duplicate explanations.
    # --------------------------------------------------------

    unique_reasons = list(dict.fromkeys(reasons))

    # --------------------------------------------------------
    # 12. Determine risk level.
    # --------------------------------------------------------

    if score >= 70:
        risk_level = "HIGH"

    elif score >= 40:
        risk_level = "THREAT"

    elif score >= 20:
        risk_level = "SUSPICIOUS"

    else:
        risk_level = "NORMAL"

    # --------------------------------------------------------
    # 13. Return result.
    # --------------------------------------------------------

    return {
        "score": score,
        "risk_level": risk_level,
        "reasons": unique_reasons,
    }
