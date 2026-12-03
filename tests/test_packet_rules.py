
import pytest

from detection.packet_rules import (
    check_unusual_outbound_port,
    check_packet_volume_anomaly,
    check_repeated_outbound_destination,
)


# --------------------------------------------------
# 1. UNUSUAL OUTBOUND PORT TESTS
# --------------------------------------------------

@pytest.mark.parametrize("port", [53, 80, 443])
def test_common_ports(port):
    assert check_unusual_outbound_port(port) is False


def test_unusual_port():
    assert check_unusual_outbound_port(4444) is True


def test_missing_port():
    assert check_unusual_outbound_port(None) is False


def test_custom_common_ports():
    custom_ports = {443, 8443}

    assert check_unusual_outbound_port(
        8443,
        common_ports=custom_ports
    ) is False

    assert check_unusual_outbound_port(
        4444,
        common_ports=custom_ports
    ) is True


def test_invalid_port_type():
    assert check_unusual_outbound_port("https") is False


# --------------------------------------------------
# 2. PACKET VOLUME ANOMALY TESTS
# --------------------------------------------------

def test_normal_packet_volume():
    assert check_packet_volume_anomaly(200) is False


def test_zero_packet_volume():
    assert check_packet_volume_anomaly(0) is False


def test_high_packet_volume():
    assert check_packet_volume_anomaly(1500) is True


def test_packet_volume_at_threshold():
    assert check_packet_volume_anomaly(1000) is False


def test_negative_packet_volume():
    assert check_packet_volume_anomaly(-1) is False


def test_custom_packet_volume_threshold():
    assert check_packet_volume_anomaly(
        600,
        threshold=500
    ) is True


def test_custom_threshold_boundary():
    assert check_packet_volume_anomaly(
        500,
        threshold=500
    ) is False


# --------------------------------------------------
# 3. REPEATED OUTBOUND DESTINATION TESTS
# --------------------------------------------------

def test_repeated_outbound_destination():
    destinations = [
        {
            "destination_ip": "203.0.113.10",
            "destination_port": 4444
        }
        for _ in range(10)
    ]

    assert check_repeated_outbound_destination(
        "203.0.113.10",
        4444,
        destinations
    ) is True


def test_repeated_destination_below_threshold():
    destinations = [
        {
            "destination_ip": "203.0.113.10",
            "destination_port": 4444
        }
        for _ in range(5)
    ]

    assert check_repeated_outbound_destination(
        "203.0.113.10",
        4444,
        destinations
    ) is False


def test_repeated_destination_different_port():
    destinations = [
        {
            "destination_ip": "203.0.113.10",
            "destination_port": 4444
        }
        for _ in range(10)
    ]

    assert check_repeated_outbound_destination(
        "203.0.113.10",
        443,
        destinations
    ) is False


def test_repeated_destination_different_ip():
    destinations = [
        {
            "destination_ip": "203.0.113.20",
            "destination_port": 4444
        }
        for _ in range(10)
    ]

    assert check_repeated_outbound_destination(
        "203.0.113.10",
        4444,
        destinations
    ) is False


def test_repeated_destination_invalid_port():
    assert check_repeated_outbound_destination(
        "203.0.113.10",
        70000,
        []
    ) is False


def test_repeated_destination_invalid_input():
    assert check_repeated_outbound_destination(
        "",
        4444,
        []
    ) is False


def test_repeated_destination_empty_history():
    assert check_repeated_outbound_destination(
        "203.0.113.10",
        4444,
        []
    ) is False



# --------------------------------------------------
# 4. ADDITIONAL INPUT VALIDATION TESTS
# --------------------------------------------------

@pytest.mark.parametrize(
    "port",
    [0, -1, 65536, True, "443", None]
)
def test_invalid_unusual_port_inputs(port):
    assert check_unusual_outbound_port(port) is False


def test_invalid_custom_common_ports():
    assert check_unusual_outbound_port(
        4444,
        common_ports=[]
    ) is True


@pytest.mark.parametrize(
    "count",
    [-1, True, "100", None, float("nan"), float("inf")]
)
def test_invalid_packet_counts(count):
    assert check_packet_volume_anomaly(count) is False


@pytest.mark.parametrize(
    "threshold",
    [-1, True, "100", float("nan"), float("inf")]
)
def test_invalid_packet_volume_threshold(threshold):
    assert check_packet_volume_anomaly(
        200,
        threshold=threshold
    ) is False


def test_invalid_destination_ip():
    destinations = [
        {
            "destination_ip": "not-an-ip",
            "destination_port": 4444
        }
        for _ in range(10)
    ]

    assert check_repeated_outbound_destination(
        "not-an-ip",
        4444,
        destinations
    ) is False


def test_repeated_destination_invalid_threshold():
    destinations = [
        {
            "destination_ip": "203.0.113.10",
            "destination_port": 4444
        }
        for _ in range(10)
    ]

    assert check_repeated_outbound_destination(
        "203.0.113.10",
        4444,
        destinations,
        threshold=0
    ) is False


def test_repeated_destination_malformed_history_entry():
    destinations = [
        None,
        "invalid record",
        {"destination_ip": "invalid-ip", "destination_port": 4444},
        {"destination_ip": "203.0.113.10", "destination_port": 4444},
    ]

    assert check_repeated_outbound_destination(
        "203.0.113.10",
        4444,
        destinations,
        threshold=2
    ) is False
