from datetime import datetime
from backend.database import insert_connection

import socket
import threading
import time

from collections import Counter, deque

from scapy.all import sniff, IP, TCP, UDP

from detection.packet_rules import (
    COMMON_PACKET_PORTS,
    check_unusual_outbound_port,
    check_packet_volume_anomaly,
    check_repeated_outbound_destination,
)


# ============================================================
# Configuration
# ============================================================

PACKET_WINDOW_SECONDS = 10
PACKET_VOLUME_THRESHOLD = 1000
REPEATED_DESTINATION_THRESHOLD = 10

MEDIUM_UNUSUAL_PORT_THRESHOLD = 10
HIGH_UNUSUAL_PORT_THRESHOLD = 50

MEDIUM_ANOMALY_THRESHOLD = 2
HIGH_ANOMALY_THRESHOLD = 5

COMMON_PORTS = COMMON_PACKET_PORTS


# ============================================================
# Thread Safety
# ============================================================

_statistics_lock = threading.RLock()
_local_ip_lock = threading.Lock()


# ============================================================
# Lifetime Statistics
# ============================================================

packet_statistics = {
    "total_packets": 0,
    "tcp_packets": 0,
    "udp_packets": 0,
    "incoming_packets": 0,
    "outgoing_packets": 0,
    "other_packets": 0,
    "total_bytes": 0,
    "unusual_port_packets": 0,
    "packet_volume_anomalies": 0,
    "repeated_destination_anomalies": 0,
}

unusual_ports = Counter()


# ============================================================
# Rolling Observation Window
# ============================================================

recent_packet_times = deque()
recent_destinations = deque()

destination_counts = Counter()

recent_anomaly_events = deque()
repeated_destination_alerts = deque()

reported_repeated_destinations = set()

volume_anomaly_active = False


# ============================================================
# Local IP Detection and Cache
# ============================================================

_local_ip_cache = None


def get_local_ip():
    """Determine the preferred local IPv4 address."""

    connection = None

    try:
        connection = socket.socket(
            socket.AF_INET,
            socket.SOCK_DGRAM
        )

        connection.connect(("8.8.8.8", 80))

        return connection.getsockname()[0]

    except OSError:
        return "127.0.0.1"

    finally:
        if connection is not None:
            connection.close()


def get_cached_local_ip():
    """Return the cached local IP address."""

    global _local_ip_cache

    if _local_ip_cache is None:

        with _local_ip_lock:

            if _local_ip_cache is None:
                _local_ip_cache = get_local_ip()

    return _local_ip_cache


def refresh_local_ip():
    """Refresh the cached local IP address."""

    global _local_ip_cache

    with _local_ip_lock:

        _local_ip_cache = get_local_ip()

        return _local_ip_cache


# ============================================================
# Rolling Window Cleanup
# ============================================================

def _remove_expired_records(now):
    """Remove records older than the rolling observation window."""

    cutoff = now - PACKET_WINDOW_SECONDS

    while (
        recent_packet_times
        and recent_packet_times[0] < cutoff
    ):
        recent_packet_times.popleft()

    while (
        recent_destinations
        and recent_destinations[0]["timestamp"] < cutoff
    ):

        record = recent_destinations.popleft()

        key = (
            record["destination_ip"],
            record["destination_port"]
        )

        destination_counts[key] -= 1

        if destination_counts[key] <= 0:
            del destination_counts[key]

        if (
            destination_counts.get(key, 0)
            < REPEATED_DESTINATION_THRESHOLD
        ):
            reported_repeated_destinations.discard(key)

    while (
        recent_anomaly_events
        and recent_anomaly_events[0]["timestamp"] < cutoff
    ):
        recent_anomaly_events.popleft()

    while (
        repeated_destination_alerts
        and repeated_destination_alerts[0]["timestamp"] < cutoff
    ):
        repeated_destination_alerts.popleft()


# ============================================================
# Anomaly Recording
# ============================================================

def _record_anomaly(event_type, now, details=None):
    """Record a recent anomaly event."""

    event = {
        "timestamp": now,
        "type": event_type,
    }

    if details is not None:
        event["details"] = details

    recent_anomaly_events.append(event)


# ============================================================
# Packet Status
# ============================================================

def get_packet_status():
    """Calculate status from anomalies in the rolling window."""

    now = time.monotonic()

    with _statistics_lock:

        _remove_expired_records(now)

        unusual_count = sum(
            event["type"] == "unusual_port"
            for event in recent_anomaly_events
        )

        volume_count = sum(
            event["type"] == "packet_volume"
            for event in recent_anomaly_events
        )

        repeated_count = sum(
            event["type"] == "repeated_destination"
            for event in recent_anomaly_events
        )

    if (
        unusual_count >= HIGH_UNUSUAL_PORT_THRESHOLD
        or volume_count >= HIGH_ANOMALY_THRESHOLD
        or repeated_count >= HIGH_ANOMALY_THRESHOLD
    ):
        return "HIGH"

    if (
        unusual_count >= MEDIUM_UNUSUAL_PORT_THRESHOLD
        or volume_count >= MEDIUM_ANOMALY_THRESHOLD
        or repeated_count >= MEDIUM_ANOMALY_THRESHOLD
    ):
        return "MEDIUM"

    if unusual_count or volume_count or repeated_count:
        return "LOW"

    return "NORMAL"


# ============================================================
# Main Packet Analysis
# ============================================================

def analyze_packet(packet):
    """
    Analyse an individual packet.

    Processing order:
    1. Validate packet.
    2. Extract IP information.
    3. Identify protocol and ports.
    4. Determine packet direction.
    5. Save connection observation.
    6. Update packet statistics.
    7. Run anomaly detection.
    """

    global volume_anomaly_active

    # --------------------------------------------------------
    # Step 1: Validate IP packet
    # --------------------------------------------------------

    if not packet.haslayer(IP):
        return

    ip_layer = packet[IP]

    source_ip = ip_layer.src
    destination_ip = ip_layer.dst

    # --------------------------------------------------------
    # Step 2: Identify Protocol
    # --------------------------------------------------------

    if packet.haslayer(TCP):

        source_port = packet[TCP].sport
        destination_port = packet[TCP].dport

        protocol = "TCP"

    elif packet.haslayer(UDP):

        source_port = packet[UDP].sport
        destination_port = packet[UDP].dport

        protocol = "UDP"

    else:
        return

    # --------------------------------------------------------
    # Step 3: Determine Local IP
    # --------------------------------------------------------

    local_ip = get_cached_local_ip()

    # --------------------------------------------------------
    # Step 4: Determine Packet Direction
    # --------------------------------------------------------

    if source_ip == local_ip:

        direction = "OUTGOING"

    elif destination_ip == local_ip:

        direction = "INCOMING"

    else:

        direction = "OTHER"

    # --------------------------------------------------------
    # Step 5: Calculate Packet Size
    # --------------------------------------------------------

    packet_size = len(packet)

    # --------------------------------------------------------
    # Step 6: Save Packet Observation in Database
    # --------------------------------------------------------

    if direction == "OUTGOING":

        local_port = source_port
        remote_port = destination_port
        remote_ip = destination_ip

    elif direction == "INCOMING":

        local_port = destination_port
        remote_port = source_port
        remote_ip = source_ip

    else:

        local_port = None
        remote_port = None
        remote_ip = None

    if direction in ("OUTGOING", "INCOMING"):

        insert_connection({

            "timestamp": datetime.now().astimezone().isoformat(),

            "local_ip": local_ip,

            "local_port": local_port,

            "remote_ip": remote_ip,

            "remote_port": remote_port,

            "status": "OBSERVED",

            "pid": None,

            "process_name": None,

            "process_path": None,

            "risk_score": 0,

            "risk_reasons": [],

            "traffic_type": direction,

            "protocol": protocol

        })

    # --------------------------------------------------------
    # Step 7: Update Packet Statistics
    # --------------------------------------------------------

    now = time.monotonic()

    with _statistics_lock:

        packet_statistics["total_packets"] += 1

        packet_statistics["total_bytes"] += packet_size

        if protocol == "TCP":

            packet_statistics["tcp_packets"] += 1

        else:

            packet_statistics["udp_packets"] += 1

        if direction == "OUTGOING":

            packet_statistics["outgoing_packets"] += 1

        elif direction == "INCOMING":

            packet_statistics["incoming_packets"] += 1

        else:

            packet_statistics["other_packets"] += 1

        # ----------------------------------------------------
        # Step 8: Update Rolling Packet Window
        # ----------------------------------------------------

        recent_packet_times.append(now)

        _remove_expired_records(now)

        # ----------------------------------------------------
        # Step 9: Packet Volume Anomaly Detection
        # ----------------------------------------------------

        volume_exceeded = check_packet_volume_anomaly(

            len(recent_packet_times),

            threshold=PACKET_VOLUME_THRESHOLD,

        )

        if volume_exceeded and not volume_anomaly_active:

            packet_statistics["packet_volume_anomalies"] += 1

            _record_anomaly(

                "packet_volume",

                now,

                {
                    "window_packets": len(recent_packet_times),

                    "threshold": PACKET_VOLUME_THRESHOLD,
                },

            )

        volume_anomaly_active = volume_exceeded

        # ----------------------------------------------------
        # Step 10: Analyse Outgoing Traffic Only
        # ----------------------------------------------------

        if direction != "OUTGOING":
            return

        # ----------------------------------------------------
        # Rule 1: Unusual Outbound Port Detection
        # ----------------------------------------------------

        if check_unusual_outbound_port(destination_port):

            packet_statistics["unusual_port_packets"] += 1

            unusual_ports[destination_port] += 1

            _record_anomaly(

                "unusual_port",

                now,

                {
                    "destination_ip": destination_ip,

                    "destination_port": destination_port,

                    "protocol": protocol,
                },

            )

        # ----------------------------------------------------
        # Rule 2: Repeated Outbound Destination Detection
        # ----------------------------------------------------

        recent_destinations.append({

            "timestamp": now,

            "destination_ip": destination_ip,

            "destination_port": destination_port,

        })

        key = (
            destination_ip,
            destination_port
        )

        destination_counts[key] += 1

        destination_snapshot = [

            {
                "destination_ip": record["destination_ip"],

                "destination_port": record["destination_port"],
            }

            for record in recent_destinations

        ]

        if (

            key not in reported_repeated_destinations

            and check_repeated_outbound_destination(

                destination_ip,

                destination_port,

                destination_snapshot,

                threshold=REPEATED_DESTINATION_THRESHOLD,

            )

        ):

            packet_statistics[
                "repeated_destination_anomalies"
            ] += 1

            alert = {

                "timestamp": now,

                "destination_ip": destination_ip,

                "destination_port": destination_port,

                "protocol": protocol,

                "observations_in_window": destination_counts[key],

                "threshold": REPEATED_DESTINATION_THRESHOLD,

            }

            repeated_destination_alerts.append(alert)

            _record_anomaly(
                "repeated_destination",
                now,
                alert.copy()
            )

            reported_repeated_destinations.add(key)


# ============================================================
# Get Packet Statistics
# ============================================================

def get_packet_statistics():
    """Return packet statistics and recent detection details."""

    with _statistics_lock:

        now = time.monotonic()

        _remove_expired_records(now)

        result = dict(packet_statistics)

        result["unusual_ports"] = dict(unusual_ports)

        result["packets_in_current_window"] = len(
            recent_packet_times
        )

        result["packet_window_seconds"] = PACKET_WINDOW_SECONDS

        result["packet_volume_threshold"] = PACKET_VOLUME_THRESHOLD

        result["repeated_destination_threshold"] = (
            REPEATED_DESTINATION_THRESHOLD
        )

        result["recent_anomaly_events"] = len(
            recent_anomaly_events
        )

        # Include recent repeated-destination alerts.

        result["recent_repeated_destinations"] = [

            alert.copy()

            for alert in repeated_destination_alerts

        ]

        # Include local IP address.

        result["local_ip"] = get_cached_local_ip()

    result["packet_status"] = get_packet_status()

    return result


# ============================================================
# Reset Packet Statistics
# ============================================================

def reset_packet_statistics():
    """Clear statistics and detection state."""

    global volume_anomaly_active

    with _statistics_lock:

        for key in packet_statistics:

            packet_statistics[key] = 0

        unusual_ports.clear()

        repeated_destination_alerts.clear()

        recent_packet_times.clear()

        recent_destinations.clear()

        destination_counts.clear()

        recent_anomaly_events.clear()

        reported_repeated_destinations.clear()

        volume_anomaly_active = False


# ============================================================
# Standalone Packet Capture
# ============================================================

def start_packet_capture():
    """Start packet capture in the foreground."""

    print("Starting NetWatch packet monitor...")

    print(
        f"Detected local IP: {get_cached_local_ip()}"
    )

    print("Capturing packets...")

    print("Press Ctrl+C to stop.")

    try:

        sniff(
            prn=analyze_packet,
            store=False
        )

    except KeyboardInterrupt:

        pass

    finally:

        print("\nPacket capture stopped.")

        print(get_packet_statistics())


# ============================================================
# Main
# ============================================================

if __name__ == "__main__":

    start_packet_capture()
