# NetWatch — Multi-Device Network Security Monitoring System

NetWatch is a Python-based network security monitoring system that collects and analyses network connection information from multiple devices through a centralised monitoring server.

Built using Flask, lightweight monitoring agents, and SQLite, the system provides device authentication, periodic connection reporting, rule-based risk detection, and security event monitoring through a central web application.

## Features

- **Network Monitoring:** Collects TCP and UDP connection information, including IP addresses, ports, connection states, and available process details.
- **Multi-Device Support:** Monitors multiple registered devices through a centralised server.
- **Device Authentication:** Uses bearer tokens to authenticate monitoring agents.
- **Automated Reporting:** Generates unique report IDs and maintains historical connection observations, including empty reports.
- **Risk Detection:** Evaluates network activity using configurable rules and numerical risk scores.
- **Security Events:** Records connections that meet configured risk thresholds.
- **Web Dashboard:** Provides an authenticated interface for accessing monitoring information.
- **REST API:** Supports device registration, authentication, report submission, and monitoring data retrieval.

## Architecture

NetWatch follows a centralised client-server architecture. Individual monitoring agents collect network information and submit reports to a central Flask server through authenticated REST API requests.

```text
+--------------------+       +--------------------+
|   Monitored PC 1   |       |   Monitored PC 2   |
|                    |       |                    |
|   NetWatch Agent   |       |   NetWatch Agent   |
+---------+----------+       +----------+---------+
          |                             |
          +-------------+---------------+
                        |
                 Authenticated
                    REST API
                        |
                        v
             +----------------------+
             |    Flask Server     |
             |                      |
             | Device Authentication|
             | Data Validation      |
             | Risk Detection       |
             | Report Management    |
             +----------+-----------+
                        |
                        v
             +----------------------+
             |    SQLite Database   |
             |                      |
             | Devices              |
             | Reports              |
             | Connections          |
             | Security Events      |
             +----------+-----------+
                        |
                        v
             +----------------------+
             |    Web Dashboard     |
             +----------------------+
```

Agents submit connection snapshots at a configured interval of 10 seconds. The server validates each submission and associates it with the authenticated device.

## Technology Stack

| Component | Technology |
|---|---|
| Language | Python 3.13 |
| Backend | Flask |
| Network Monitoring | psutil |
| Packet Monitoring | Scapy |
| HTTP Communication | Requests |
| Database | SQLite |
| Credential Storage | Python Keyring |
| Authentication | Bearer Tokens |
| Frontend | HTML, CSS, JavaScript |
| Testing | pytest |
| Version Control | Git, GitHub |

## Project Structure

```text
net_watch/
├── agent/          # Monitoring agent and API client
├── backend/        # Flask application, APIs and database
├── detection/      # Detection rules and risk scoring
├── templates/      # Dashboard and login pages
├── static/         # Frontend static resources
├── tests/          # Automated tests
├── requirements.txt
├── check_live_risks.py
└── README.md
```

## Installation

**1. Clone the repository**

```powershell
git clone https://github.com/priyamvada-2804/net_watch.git
cd net_watch
```

**2. Create and activate a virtual environment**

```powershell
py -m venv .venv
.\.venv\Scripts\Activate.ps1
```

**3. Install dependencies**

```powershell
python -m pip install -r requirements.txt
```

**4. Configure the application**

Set the required Flask secret key using the `NETWATCH_SECRET_KEY` environment variable and configure administrator credentials as expected by the application.

**5. Start the central server**

```powershell
python -m backend.app
```

Open `http://127.0.0.1:5000` in your browser.

**6. Start the monitoring agent**

In a separate terminal:

```powershell
python -m agent.main
```

The agent loads its credentials, authenticates with the server, collects network connections, and periodically submits reports.

## REST API

| Endpoint | Method | Description |
|---|---|---|
| `/api/agent/register` | POST | Register a monitoring device |
| `/api/agent/me` | GET | Retrieve authenticated device identity |
| `/api/agent/connections` | POST | Submit connection reports |
| `/api/admin/latest-reports` | GET | Retrieve latest device reports |
| `/api/devices` | GET | Retrieve registered devices |
| `/api/connections` | GET | Retrieve connection information |
| `/api/security-events` | GET | Retrieve security events |

Administrator endpoints require an authenticated administrator session. Agent endpoints require device authentication.

## Risk Scoring

NetWatch uses configurable rule-based checks to assign risk scores to network connections.

| Score | Classification |
|---|---|
| 0–19 | NORMAL |
| 20–39 | SUSPICIOUS |
| 40–69 | THREAT |
| 70+ | HIGH |

Risk scores are indicators for further investigation and do not independently establish malicious activity.

## Testing

Run the automated test suite:

```powershell
python -m pytest -v
```

**Current development test status: 186 tests passed.**

Tests cover agent communication, authentication, database operations, connection validation, detection rules, risk scoring, device APIs, packet monitoring, and process verification.

## Limitations and Future Work

Current limitations include platform-dependent monitoring capabilities, possible false positives from rule-based detection, and additional packet-capture requirements on Windows.

Planned improvements include:

- Complete multi-device dashboard integration.
- Device heartbeat and reporting status.
- HTTPS and additional authentication safeguards.
- Request replay protection and audit logging.
- Improved packet and protocol monitoring.
- Historical analytics and visualisation.
- Expanded testing and deployment documentation.

## Disclaimer

NetWatch is an educational project intended for authorised monitoring of systems that you own or have permission to monitor. Its risk scores and alerts are indicators for investigation, not definitive proof of malicious activity. It is not a replacement for a production-grade security monitoring system.

## Author

**GitHub:** https://github.com/priyamvada-2804

**Repository:** https://github.com/priyamvada-2804/net_watch
