
from detection.risk_score import calculate_risk


def test_normal_https_connection():
    """Recognized browser using HTTPS should be normal."""
    connection = {
        "remote_ip": "203.0.113.10",
        "remote_port": 443,
        "status": "ESTABLISHED",
        "pid": 1234,
        "process_name": "chrome.exe",
        "traffic_type": "EXTERNAL",
    }

    result = calculate_risk(connection)

    assert result["score"] == 0
    assert result["risk_level"] == "NORMAL"


def test_unknown_external_process_on_unusual_port():
    """Unknown external process on an unusual port should be flagged."""
    connection = {
        "remote_ip": "203.0.113.20",
        "remote_port": 45678,
        "status": "ESTABLISHED",
        "pid": None,
        "process_name": None,
        "traffic_type": "EXTERNAL",
    }

    result = calculate_risk(connection)

    assert result["score"] == 40
    assert result["risk_level"] == "THREAT"
    assert "Unusual remote port" in result["reasons"]


def test_repeated_normal_https_is_not_suspicious():
    """Repeated ordinary HTTPS traffic alone should not raise risk."""
    connection = {
        "remote_ip": "203.0.113.30",
        "remote_port": 443,
        "status": "ESTABLISHED",
        "pid": 1234,
        "process_name": "chrome.exe",
        "traffic_type": "EXTERNAL",
    }

    connections = [connection.copy() for _ in range(3)]

    result = calculate_risk(connection, connections)

    assert result["score"] == 0
    assert result["risk_level"] == "NORMAL"
    assert "Repeated destination" not in result["reasons"]


def test_localhost_connection_is_normal():
    """Localhost traffic should not receive risk points."""
    connection = {
        "remote_ip": "127.0.0.1",
        "remote_port": 45678,
        "status": "ESTABLISHED",
        "pid": 1234,
        "process_name": "python.exe",
        "traffic_type": "LOCAL",
    }

    result = calculate_risk(connection)

    assert result["score"] == 0
    assert result["risk_level"] == "NORMAL"
    assert result["reasons"] == []


def test_known_process_on_unusual_port_is_flagged():
    """A known process using an unusual port should be flagged."""
    connection = {
        "remote_ip": "203.0.113.40",
        "remote_port": 7500,
        "status": "ESTABLISHED",
        "pid": 4536,
        "process_name": "NortonSvc.exe",
        "traffic_type": "EXTERNAL",
    }

    result = calculate_risk(connection)

    assert result["score"] == 30
    assert result["risk_level"] == "SUSPICIOUS"
    assert "Unusual remote port" in result["reasons"]
