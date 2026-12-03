from detection.risk_score import calculate_risk
from detection.rules import check_repeated_destination
from backend.baseline import (
    analyze_connection,
    classify_familiarity
)


def test_low_risk_connection():
    connection = {
        "remote_ip": "8.8.8.8",
        "remote_port": 443,
        "status": "ESTABLISHED"
    }

    result = calculate_risk(connection)

    assert result["score"] == 0
    assert result["reasons"] == []


def test_suspicious_connection():
    connection = {
        "remote_ip": "8.8.8.8",
        "remote_port": 443,
        "status": "TIME_WAIT"
    }

    result = calculate_risk(connection)

    assert result["score"] == 20
    assert "Connection in TIME_WAIT state" in result["reasons"]


def test_threat_connection():
    connection = {
        "remote_ip": "8.8.8.8",
        "remote_port": 12345,
        "status": "ESTABLISHED"
    }

    result = calculate_risk(connection)

    assert result["score"] == 40
    assert "Unusual remote port" in result["reasons"]


def test_combined_risk():
    connection = {
        "remote_ip": "8.8.8.8",
        "remote_port": 12345,
        "status": "TIME_WAIT"
    }

    result = calculate_risk(connection)

    assert result["score"] == 60
    assert "Unusual remote port" in result["reasons"]
    assert "Connection in TIME_WAIT state" in result["reasons"]


def test_localhost_connection():
    connection = {
        "remote_ip": "127.0.0.1",
        "remote_port": 12345,
        "status": "ESTABLISHED"
    }

    result = calculate_risk(connection)

    assert result["score"] == 0
    assert result["reasons"] == []


def test_repeated_destination():
    connections = [
        {
            "remote_ip": "8.8.8.8",
            "remote_port": 443
        },
        {
            "remote_ip": "8.8.8.8",
            "remote_port": 443
        },
        {
            "remote_ip": "8.8.8.8",
            "remote_port": 443
        }
    ]

    result = check_repeated_destination(
        connections[0],
        connections
    )

    assert result is True


def test_non_repeated_destination():
    connections = [
        {
            "remote_ip": "8.8.8.8",
            "remote_port": 443
        },
        {
            "remote_ip": "1.1.1.1",
            "remote_port": 443
        }
    ]

    result = check_repeated_destination(
        connections[0],
        connections
    )

    assert result is False



def test_repeated_destination_risk():
    connections = [
        {
            "remote_ip": "8.8.8.8",
            "remote_port": 443,
            "status": "ESTABLISHED",
            "pid": 1234,
            "process_name": "chrome.exe",
            "traffic_type": "EXTERNAL",
        }
        for _ in range(3)
    ]

    result = calculate_risk(
        connections[0],
        connections
    )

    # Repeated normal HTTPS traffic alone is not suspicious.
    assert result["score"] == 0
    assert result["risk_level"] == "NORMAL"
    assert "Repeated destination" not in result["reasons"]


def test_process_pid_information():
    from backend.network_monitor import get_network_connections

    connections = get_network_connections()

    assert isinstance(connections, list)

    if connections:
        connection = connections[0]

        assert "pid" in connection
        assert "process_name" in connection


def test_combined_known_process_risk():
    connection = {
        "remote_ip": "57.144.57.32",
        "remote_port": 5222,
        "status": "TIME_WAIT",
        "pid": 16584,
        "process_name": "msedgewebview2.exe",
        "traffic_type": "EXTERNAL"
    }

    result = calculate_risk(connection)

    assert result["score"] == 50
    assert "Unusual remote port" in result["reasons"]
    assert "Connection in TIME_WAIT state" in result["reasons"]


def test_high_risk_repeated_external_destination():
    connections = [
        {
            "remote_ip": "8.8.8.8",
            "remote_port": 12345,
            "status": "ESTABLISHED",
            "pid": 9999,
            "process_name": "unknown.exe",
            "traffic_type": "EXTERNAL"
        },
        {
            "remote_ip": "8.8.8.8",
            "remote_port": 12345,
            "status": "ESTABLISHED",
            "pid": 9999,
            "process_name": "unknown.exe",
            "traffic_type": "EXTERNAL"
        },
        {
            "remote_ip": "8.8.8.8",
            "remote_port": 12345,
            "status": "ESTABLISHED",
            "pid": 9999,
            "process_name": "unknown.exe",
            "traffic_type": "EXTERNAL"
        }
    ]

    result = calculate_risk(
        connections[0],
        connections
    )

    assert result["score"] == 70
    assert "Unusual remote port" in result["reasons"]
    assert "Repeated destination" in result["reasons"]
    assert "Repeated external destination" in result["reasons"]


def test_known_process_unusual_port_is_suspicious():
    connection = {
        "remote_ip": "136.92.7.94",
        "remote_port": 7500,
        "status": "ESTABLISHED",
        "pid": 4536,
        "process_name": "NortonSvc.exe",
        "traffic_type": "EXTERNAL"
    }

    result = calculate_risk(connection)

    assert result["score"] == 30
    assert "Unusual remote port" in result["reasons"]


def test_known_process_repeated_unusual_destination():
    connections = [
        {
            "remote_ip": "136.92.7.94",
            "remote_port": 7500,
            "status": "ESTABLISHED",
            "pid": 4536,
            "process_name": "NortonSvc.exe",
            "traffic_type": "EXTERNAL"
        },
        {
            "remote_ip": "136.92.7.94",
            "remote_port": 7500,
            "status": "ESTABLISHED",
            "pid": 4536,
            "process_name": "NortonSvc.exe",
            "traffic_type": "EXTERNAL"
        },
        {
            "remote_ip": "136.92.7.94",
            "remote_port": 7500,
            "status": "ESTABLISHED",
            "pid": 4536,
            "process_name": "NortonSvc.exe",
            "traffic_type": "EXTERNAL"
        }
    ]

    result = calculate_risk(
        connections[0],
        connections
    )

    assert result["score"] == 60
    assert "Unusual remote port" in result["reasons"]
    assert "Repeated destination" in result["reasons"]
    assert "Repeated external destination" in result["reasons"]


# ============================================================
# BEHAVIORAL BASELINE TESTS
# ============================================================

def test_baseline_new_process_destination():
    connection = {
        "remote_ip": "203.0.113.10",
        "remote_port": 443,
        "process_name": "unknown.exe",
        "traffic_type": "EXTERNAL"
    }

    history = []

    result = analyze_connection(
        connection,
        history
    )

    behavior = classify_familiarity(
        connection,
        history
    )

    assert result["destination_frequency"] == 0
    assert result["process_destination_frequency"] == 0
    assert behavior == "NEW_PROCESS_DESTINATION"


def test_baseline_rare_destination():
    connection = {
        "remote_ip": "203.0.113.20",
        "remote_port": 443,
        "process_name": "chrome.exe",
        "traffic_type": "EXTERNAL"
    }

    history = [
        {
            "remote_ip": "203.0.113.20",
            "process_name": "chrome.exe",
            "traffic_type": "EXTERNAL"
        }
    ]

    result = analyze_connection(
        connection,
        history
    )

    behavior = classify_familiarity(
        connection,
        history
    )

    assert result["destination_frequency"] == 1
    assert result["process_destination_frequency"] == 1
    assert behavior == "RARE_DESTINATION"


def test_baseline_familiar_destination():
    connection = {
        "remote_ip": "203.0.113.30",
        "remote_port": 443,
        "process_name": "msedge.exe",
        "traffic_type": "EXTERNAL"
    }

    history = [
        {
            "remote_ip": "203.0.113.30",
            "process_name": "msedge.exe",
            "traffic_type": "EXTERNAL"
        },
        {
            "remote_ip": "203.0.113.30",
            "process_name": "msedge.exe",
            "traffic_type": "EXTERNAL"
        },
        {
            "remote_ip": "203.0.113.30",
            "process_name": "msedge.exe",
            "traffic_type": "EXTERNAL"
        }
    ]

    result = analyze_connection(
        connection,
        history
    )

    behavior = classify_familiarity(
        connection,
        history
    )

    assert result["destination_frequency"] == 3
    assert result["process_destination_frequency"] == 3
    assert behavior == "FAMILIAR"


def test_baseline_ignores_local_traffic():
    connection = {
        "remote_ip": "127.0.0.1",
        "remote_port": 5000,
        "process_name": "python.exe",
        "traffic_type": "NETWATCH_INTERNAL"
    }

    history = [
        {
            "remote_ip": "127.0.0.1",
            "process_name": "python.exe",
            "traffic_type": "NETWATCH_INTERNAL"
        }
    ]

    result = analyze_connection(
        connection,
        history
    )

    behavior = classify_familiarity(
        connection,
        history
    )

    assert result["destination_frequency"] == 0
    assert result["process_destination_frequency"] == 0
    assert behavior == "NOT_APPLICABLE"

def test_new_destination_does_not_increase_risk_by_itself():
    connection = {
        "remote_ip": "203.0.113.40",
        "remote_port": 443,
        "status": "ESTABLISHED",
        "pid": 1234,
        "process_name": "chrome.exe",
        "traffic_type": "EXTERNAL"
    }

    result = calculate_risk(connection)

    assert result["score"] == 0
    assert result["risk_level"] == "NORMAL"

def test_simulated_high_risk_connection():
    from detection.risk_score import calculate_risk

    # Simulated data only — no real network connection.
    connection = {
        "remote_ip": "203.0.113.25",
        "remote_port": 45678,
        "status": "ESTABLISHED",
        "pid": 12345,
        "process_name": "unknown_test_app.exe",
        "traffic_type": "EXTERNAL",
    }

    result = calculate_risk(
        connection,
        [connection],
    )

    assert result["score"] >= 40
    assert result["risk_level"] == "THREAT"
    assert "Unusual remote port" in result["reasons"]


def test_signed_process_on_unusual_port_remains_suspicious():
    # Simulated connection with a valid executable signature.
    connection = {
        "remote_ip": "203.0.113.50",
        "remote_port": 7500,
        "status": "ESTABLISHED",
        "pid": 4536,
        "process_name": "NortonSvc.exe",
        "traffic_type": "EXTERNAL",
        "signature_verified": True,
        "signature_status": "Valid",
        "signature_signer": "CN=Gen Digital Inc.",
    }

    result = calculate_risk(connection)

    # A valid signature must not hide an unusual port.
    assert result["score"] == 30
    assert result["risk_level"] == "SUSPICIOUS"
    assert "Unusual remote port" in result["reasons"]


def test_private_network_rpc_time_wait_is_not_automatically_a_threat():
    connection = {
        "remote_ip": "10.68.16.11",
        "remote_port": 135,
        "status": "TIME_WAIT",
        "pid": None,
        "process_name": None,
        "traffic_type": "PRIVATE",
    }

    result = calculate_risk(connection)

    assert result["score"] < 40


def test_external_unusual_port_without_process_remains_a_threat():
    connection = {
        "remote_ip": "8.8.8.8",
        "remote_port": 12345,
        "status": "ESTABLISHED",
        "pid": None,
        "process_name": None,
        "traffic_type": "EXTERNAL",
    }

    result = calculate_risk(connection)

    assert result["score"] == 40
    assert result["risk_level"] == "THREAT"
