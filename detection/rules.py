# ============================================================
# NetWatch Detection Rules
# ============================================================
#
# This module contains individual detection rules used by
# the NetWatch risk-scoring engine.
#
# The rules are intentionally conservative:
# normal browser, Windows, and common web traffic should not
# automatically be treated as malicious.
#
# Each rule returns True/False.
# The actual numerical risk score is calculated in
# detection/risk_score.py.
# ============================================================


# ------------------------------------------------------------
# Common network ports
# ------------------------------------------------------------

COMMON_PORTS = {
    53,      # DNS
    80,      # HTTP
    443,     # HTTPS
    5228     # Common Google/Android-related service traffic
}


# ------------------------------------------------------------
# Processes that are commonly expected to make network
# connections on a Windows desktop.
#
# This list is NOT a list of "safe" processes.
# It is only used to avoid treating normal known software
# as unknown.
# ------------------------------------------------------------

KNOWN_PROCESSES = {
    # Web browsers
    "msedge.exe",
    "msedgewebview2.exe",
    "chrome.exe",
    "firefox.exe",
    "brave.exe",

    # Windows networking / services
    "svchost.exe",
    "system",
    "system idle process",

    # Security software
    "nortonsvc.exe",

    # Microsoft applications
    "ms-teams.exe",
    "onedrive.exe",

    # Messaging / desktop applications
    "whatsapp.root.exe",

    # Development tools
    "code.exe",
}


# ------------------------------------------------------------
# Processes that are commonly expected to communicate with
# web services.
#
# This is more specific than KNOWN_PROCESSES.
# ------------------------------------------------------------

WEB_PROCESSES = {
    "msedge.exe",
    "msedgewebview2.exe",
    "chrome.exe",
    "firefox.exe",
    "brave.exe",
    "ms-teams.exe",
    "onedrive.exe",
    "whatsapp.root.exe",
    "code.exe",
}


# ------------------------------------------------------------
# Check whether the remote port is unusual.
# ------------------------------------------------------------

def check_unusual_port(connection):
    """
    Return True when the remote port is not one of the
    commonly expected ports.

    This rule alone does NOT mean that a connection is malicious.
    """

    remote_port = connection.get(
        "remote_port"
    )

    if remote_port is None:
        return False

    return remote_port not in COMMON_PORTS


# ------------------------------------------------------------
# Check whether a destination is repeated in the current
# network snapshot.
# ------------------------------------------------------------

def check_repeated_destination(
    connection,
    connections,
    threshold=3
):
    """
    Detect repeated connections to the same remote IP.

    A repeated destination by itself is not considered malicious.
    Many legitimate applications repeatedly contact the same
    server.
    """

    remote_ip = connection.get(
        "remote_ip"
    )

    if not remote_ip:
        return False

    count = 0

    for item in connections:

        if item.get("remote_ip") == remote_ip:
            count += 1

    return count >= threshold


# ------------------------------------------------------------
# Check whether the process is known.
# ------------------------------------------------------------

def check_known_process(connection):
    """
    Return True when the process is in the known process list.
    """

    process_name = connection.get(
        "process_name"
    )

    if not process_name:
        return False

    return process_name.lower() in KNOWN_PROCESSES


# ------------------------------------------------------------
# Check whether the process is unknown.
# ------------------------------------------------------------

def check_unknown_process(connection):
    """
    Return True when the process is missing or not present
    in the known process list.

    Missing process information is treated as unknown because
    NetWatch should not assume that an unidentified process
    is safe.
    """

    return not check_known_process(
        connection
    )


# ------------------------------------------------------------
# Check whether a process is normally associated with
# web traffic.
# ------------------------------------------------------------

def check_web_process(connection):
    """
    Return True when the process is a known application that
    commonly communicates with web services.
    """

    process_name = connection.get(
        "process_name"
    )

    if not process_name:
        return False

    return process_name.lower() in WEB_PROCESSES


# ------------------------------------------------------------
# Check for a known web process using a common web port.
# ------------------------------------------------------------

def check_normal_web_connection(connection):
    """
    Identify a connection that looks normal because:

        1. The process is a known web-capable process.
        2. The remote port is a common web port.

    This is an informational rule used to reduce false positives.
    """

    remote_port = connection.get(
        "remote_port"
    )

    if remote_port not in {
        80,
        443
    }:
        return False

    return check_web_process(
        connection
    )


# ------------------------------------------------------------
# Check for repeated external destinations using an unusual
# port.
# ------------------------------------------------------------

def check_repeated_external_destination(
    connection,
    connections,
    threshold=3
):
    """
    Detect repeated communication with the same external
    IP and remote port when the port is unusual.

    This is stronger evidence than repetition alone.
    """

    if connection.get(
        "traffic_type"
    ) != "EXTERNAL":

        return False

    if not check_unusual_port(
        connection
    ):
        return False

    remote_ip = connection.get(
        "remote_ip"
    )

    remote_port = connection.get(
        "remote_port"
    )

    if not remote_ip or remote_port is None:
        return False

    count = 0

    for item in connections:

        if (
            item.get("traffic_type") == "EXTERNAL"
            and item.get("remote_ip") == remote_ip
            and item.get("remote_port") == remote_port
        ):
            count += 1

    return count >= threshold


# ------------------------------------------------------------
# Check whether a connection is an unusual connection for
# the process.
# ------------------------------------------------------------

def check_process_port_anomaly(connection):
    """
    Detect a potentially unusual process/port combination.

    A process is considered anomalous when:

        - it is known,
        - it is not a normal web process using 80/443,
        - and it connects to an unusual remote port.

    This does NOT automatically mean malicious activity.
    The risk scoring module decides how much weight to assign
    to the signal.
    """

    if not check_unusual_port(
        connection
    ):
        return False

    process_name = connection.get(
        "process_name"
    )

    if not process_name:
        return False

    if not check_known_process(
        connection
    ):
        return False

    if check_normal_web_connection(
        connection
    ):
        return False

    return True


# ------------------------------------------------------------
# Check for an unknown process communicating externally.
# ------------------------------------------------------------

def check_unknown_external_process(connection):
    """
    Detect an external connection where the process is not
    recognized by NetWatch.

    This is a signal, not proof of malicious activity.
    """

    if connection.get(
        "traffic_type"
    ) != "EXTERNAL":

        return False

    return check_unknown_process(
        connection
    )


# ------------------------------------------------------------
# Check for a suspicious combination of signals.
# ------------------------------------------------------------

def check_combined_anomaly(
    connection,
    connections
):
    """
    Detect a stronger multi-signal anomaly.

    The rule requires multiple indicators instead of relying
    on a single weak signal.

    Indicators include:

        - unusual remote port
        - unknown process
        - repeated external destination

    At least two indicators are required.
    """

    indicators = 0

    if check_unusual_port(
        connection
    ):
        indicators += 1

    if check_unknown_process(
        connection
    ):
        indicators += 1

    if check_repeated_external_destination(
        connection,
        connections
    ):
        indicators += 1

    return indicators >= 2