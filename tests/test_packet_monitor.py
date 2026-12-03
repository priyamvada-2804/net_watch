
from scapy.all import IP, UDP

from backend import packet_monitor


def test_repeated_destination_anomaly_counted_once(monkeypatch):
    """Repeated traffic should trigger one anomaly per threshold period."""

    packet_monitor.reset_packet_statistics()

    monkeypatch.setattr(
        packet_monitor,
        "get_local_ip",
        lambda: "192.168.1.7",
    )

    for _ in range(
        packet_monitor.REPEATED_DESTINATION_THRESHOLD + 5
    ):
        packet = (
            IP(
                src="192.168.1.7",
                dst="203.0.113.10",
            )
            / UDP(
                sport=50000,
                dport=9999,
            )
        )

        packet_monitor.analyze_packet(packet)

    stats = packet_monitor.get_packet_statistics()

    assert stats["repeated_destination_anomalies"] == 1
    assert stats["outgoing_packets"] == (
        packet_monitor.REPEATED_DESTINATION_THRESHOLD + 5
    )


def test_reset_clears_repeated_destination_tracking(monkeypatch):
    """Resetting statistics should clear detection tracking."""

    packet_monitor.reset_packet_statistics()

    monkeypatch.setattr(
        packet_monitor,
        "get_local_ip",
        lambda: "192.168.1.7",
    )

    for _ in range(
        packet_monitor.REPEATED_DESTINATION_THRESHOLD
    ):
        packet = (
            IP(
                src="192.168.1.7",
                dst="203.0.113.10",
            )
            / UDP(
                sport=50000,
                dport=9999,
            )
        )

        packet_monitor.analyze_packet(packet)

    assert (
        packet_monitor.get_packet_statistics()[
            "repeated_destination_anomalies"
        ]
        == 1
    )

    packet_monitor.reset_packet_statistics()

    stats = packet_monitor.get_packet_statistics()

    assert stats["repeated_destination_anomalies"] == 0
    assert stats["total_packets"] == 0



def test_packet_volume_anomaly_counted_once(monkeypatch):
    """A sustained high packet count should trigger one anomaly."""

    packet_monitor.reset_packet_statistics()

    monkeypatch.setattr(
        packet_monitor,
        "get_local_ip",
        lambda: "192.168.1.7",
    )

    packet_monitor.PACKET_VOLUME_THRESHOLD = 3

    try:
        for _ in range(6):
            packet = (
                IP(src="192.168.1.7", dst="203.0.113.10")
                / UDP(sport=50000, dport=443)
            )
            packet_monitor.analyze_packet(packet)

        stats = packet_monitor.get_packet_statistics()

        assert stats["packet_volume_anomalies"] == 1

    finally:
        packet_monitor.PACKET_VOLUME_THRESHOLD = 1000
        packet_monitor.reset_packet_statistics()


def test_reset_clears_packet_volume_anomaly(monkeypatch):
    """Resetting statistics clears packet-volume anomaly state."""

    packet_monitor.reset_packet_statistics()

    monkeypatch.setattr(
        packet_monitor,
        "get_local_ip",
        lambda: "192.168.1.7",
    )

    packet_monitor.PACKET_VOLUME_THRESHOLD = 2

    try:
        for _ in range(3):
            packet = (
                IP(src="192.168.1.7", dst="203.0.113.10")
                / UDP(sport=50000, dport=443)
            )
            packet_monitor.analyze_packet(packet)

        assert (
            packet_monitor.get_packet_statistics()[
                "packet_volume_anomalies"
            ]
            == 1
        )

        packet_monitor.reset_packet_statistics()

        stats = packet_monitor.get_packet_statistics()

        assert stats["packet_volume_anomalies"] == 0
        assert stats["total_packets"] == 0

    finally:
        packet_monitor.PACKET_VOLUME_THRESHOLD = 1000
        packet_monitor.reset_packet_statistics()



import time

from backend import packet_monitor


def test_recent_unusual_port_event_changes_status():
    packet_monitor.reset_packet_statistics()

    try:
        with packet_monitor._statistics_lock:
            packet_monitor._record_anomaly(
                "unusual_port",
                time.monotonic(),
            )

        assert packet_monitor.get_packet_status() == "LOW"

    finally:
        packet_monitor.reset_packet_statistics()


def test_expired_anomaly_does_not_affect_status():
    packet_monitor.reset_packet_statistics()

    try:
        old_timestamp = (
            time.monotonic()
            - packet_monitor.PACKET_WINDOW_SECONDS
            - 1
        )

        with packet_monitor._statistics_lock:
            packet_monitor._record_anomaly(
                "unusual_port",
                old_timestamp,
            )

        assert packet_monitor.get_packet_status() == "NORMAL"

    finally:
        packet_monitor.reset_packet_statistics()


def test_incoming_packet_does_not_trigger_unusual_port(monkeypatch):
    """An incoming packet must not trigger the outbound-port rule."""
    packet_monitor.reset_packet_statistics()

    monkeypatch.setattr(
        packet_monitor,
        "get_local_ip",
        lambda: "192.168.1.7",
    )

    try:
        packet = (
            IP(src="203.0.113.10", dst="192.168.1.7")
            / UDP(sport=9999, dport=50000)
        )

        packet_monitor.analyze_packet(packet)
        stats = packet_monitor.get_packet_statistics()

        assert stats["incoming_packets"] == 1
        assert stats["outgoing_packets"] == 0
        assert stats["unusual_port_packets"] == 0

    finally:
        packet_monitor.reset_packet_statistics()


def test_outgoing_packet_checks_unusual_port(monkeypatch):
    """An outbound packet to an unusual port should be recorded."""
    packet_monitor.reset_packet_statistics()

    monkeypatch.setattr(
        packet_monitor,
        "get_local_ip",
        lambda: "192.168.1.7",
    )

    try:
        packet = (
            IP(src="192.168.1.7", dst="203.0.113.10")
            / UDP(sport=50000, dport=9999)
        )

        packet_monitor.analyze_packet(packet)
        stats = packet_monitor.get_packet_statistics()

        assert stats["outgoing_packets"] == 1
        assert stats["unusual_port_packets"] == 1

    finally:
        packet_monitor.reset_packet_statistics()


def test_other_traffic_is_not_counted_as_incoming_or_outgoing(
    monkeypatch,
):
    """Traffic unrelated to the local IP should be counted as other."""
    packet_monitor.reset_packet_statistics()

    monkeypatch.setattr(
        packet_monitor,
        "get_local_ip",
        lambda: "192.168.1.7",
    )

    try:
        packet = (
            IP(src="192.168.1.20", dst="192.168.1.30")
            / UDP(sport=50000, dport=443)
        )

        packet_monitor.analyze_packet(packet)
        stats = packet_monitor.get_packet_statistics()

        assert stats["other_packets"] == 1
        assert stats["incoming_packets"] == 0
        assert stats["outgoing_packets"] == 0
        assert stats["unusual_port_packets"] == 0

    finally:
        packet_monitor.reset_packet_statistics()


def test_old_packets_expire_from_rolling_window(monkeypatch):
    """Packets older than the window should no longer be counted."""
    packet_monitor.reset_packet_statistics()

    monkeypatch.setattr(
        packet_monitor,
        "get_local_ip",
        lambda: "192.168.1.7",
    )

    original_window = packet_monitor.PACKET_WINDOW_SECONDS

    try:
        packet_monitor.PACKET_WINDOW_SECONDS = 10

        with packet_monitor._statistics_lock:
            old_time = time.monotonic() - 11
            packet_monitor.recent_packet_times.append(old_time)

        packet = (
            IP(src="192.168.1.7", dst="203.0.113.10")
            / UDP(sport=50000, dport=443)
        )

        packet_monitor.analyze_packet(packet)
        stats = packet_monitor.get_packet_statistics()

        assert stats["total_packets"] == 1
        assert stats["packets_in_current_window"] == 1

    finally:
        packet_monitor.PACKET_WINDOW_SECONDS = original_window
        packet_monitor.reset_packet_statistics()
