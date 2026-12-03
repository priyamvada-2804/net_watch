
import ipaddress
import math

# ============================================================
# NetWatch Packet Detection Rules
# ============================================================

COMMON_PACKET_PORTS = {
    53,     # DNS
    80,     # HTTP
    123,    # NTP
    443,    # HTTPS
    5228,   # Common Google service traffic
}


def _is_valid_port(port):
    """Return True if the port is an integer from 1 to 65535."""
    return (
        isinstance(port, int)
        and not isinstance(port, bool)
        and 1 <= port <= 65535
    )


# ============================================================
# 1. UNUSUAL OUTBOUND PORT DETECTION
# ============================================================

def check_unusual_outbound_port(
    destination_port,
    common_ports=None
):
    """
    Flag an outbound destination port that is not in the
    configured set of common ports.

    An unusual port is an investigation signal, not proof
    of malicious activity.
    """

    if not _is_valid_port(destination_port):
        return False

    if common_ports is None:
        common_ports = COMMON_PACKET_PORTS

    if not isinstance(common_ports, (set, frozenset)):
        return True

    return destination_port not in common_ports


# ============================================================
# 2. PACKET VOLUME ANOMALY DETECTION
# ============================================================

def check_packet_volume_anomaly(
    packet_count,
    threshold=1000
):
    """
    Flag a packet count above the configured threshold.

    The caller must measure packet_count over a consistent
    observation window.

    Invalid counts or thresholds do not trigger an alert.
    """

    if (
        not isinstance(packet_count, (int, float))
        or isinstance(packet_count, bool)
        or not math.isfinite(packet_count)
        or packet_count < 0
    ):
        return False

    if (
        not isinstance(threshold, (int, float))
        or isinstance(threshold, bool)
        or not math.isfinite(threshold)
        or threshold < 0
    ):
        return False

    return packet_count > threshold


# ============================================================
# 3. REPEATED OUTBOUND DESTINATION DETECTION
# ============================================================

def check_repeated_outbound_destination(
    destination_ip,
    destination_port,
    destinations,
    threshold=10
):
    """
    Flag repeated outbound traffic to the same valid IP address
    and destination port.

    destinations must be a list or tuple of records containing:
        destination_ip
        destination_port

    Repetition is an investigation signal, not proof
    of malicious activity.
    """

    # Validate the target IP address.
    if not isinstance(destination_ip, str):
        return False

    try:
        destination_ip = str(
            ipaddress.ip_address(destination_ip)
        )
    except ValueError:
        return False

    # Validate the destination port.
    if not _is_valid_port(destination_port):
        return False

    # Validate the observation history.
    if not isinstance(destinations, (list, tuple)):
        return False

    # Validate the repetition threshold.
    if (
        not isinstance(threshold, int)
        or isinstance(threshold, bool)
        or threshold < 1
    ):
        return False

    count = 0

    for item in destinations:
        # Ignore malformed history records.
        if not isinstance(item, dict):
            continue

        item_ip = item.get("destination_ip")
        item_port = item.get("destination_port")

        if not isinstance(item_ip, str):
            continue

        # Ignore invalid IP addresses in history.
        try:
            item_ip = str(ipaddress.ip_address(item_ip))
        except ValueError:
            continue

        # Count matching IP and port pairs.
        if (
            item_ip == destination_ip
            and item_port == destination_port
        ):
            count += 1

    return count >= threshold
