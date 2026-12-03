# NetWatch — Network Security Monitoring

NetWatch is a Python-based network security monitoring project that collects active network connection information and assigns risk scores using rule-based detection.

The goal of NetWatch is to make network activity easier to understand by identifying unusual connection patterns, evaluating potential risks, and explaining why a connection may require further investigation.

## Features

- **Live Connection Monitoring:** Collects active network connection information from the local system.
- **Risk Scoring:** Assigns numerical risk scores and risk levels to network connections.
- **Rule-Based Detection:** Evaluates configured indicators such as unusual remote ports and connection states.
- **Process Awareness:** Uses available process information to provide additional context.
- **Destination Analysis:** Examines destination history and repeated connections when supported by the detection rules.
- **Web Dashboard:** Displays network monitoring information through a Flask application.
- **REST API:** Provides connection data through an API endpoint.
- **Automated Testing:** Includes tests for detection rules, risk scoring, and expected connection classifications.

## Technology Stack

- **Programming Language:** Python
- **Backend Framework:** Flask
- **Network Monitoring:** psutil
- **HTTP Library:** Requests
- **Testing Framework:** pytest
- **Frontend:** HTML, CSS, and JavaScript

## Project Structure

```text
net_watch/
├── backend/
│   ├── app.py
│   └── network_monitor.py
├── detection/
│   ├── rules.py
│   └── risk_score.py
├── tests/
│   ├── test_detection.py
│   └── test_detection_validation.py
├── templates/
│   └── index.html
├── static/
├── requirements.txt
└── README.md
```

## Requirements

- Python 3.13 or a compatible Python version
- Git
- Windows PowerShell for the setup commands below
- Internet access to clone the repository and install dependencies

## Installation and Setup

### 1. Clone the repository

Open PowerShell or the VS Code terminal and run:

```bash
git clone https://github.com/priyamvada-2804/net_watch.git
cd net_watch
```

### 2. Create a virtual environment

```powershell
py -m venv .venv
```

### 3. Activate the virtual environment

```powershell
.\.venv\Scripts\Activate.ps1
```

If PowerShell blocks activation, run the following command in the same terminal and try activating again:

```powershell
Set-ExecutionPolicy -Scope Process -ExecutionPolicy RemoteSigned
```

### 4. Install dependencies

```powershell
python -m pip install -r requirements.txt
```

### 5. Start the application

From the project root directory, run:

```powershell
python -m backend.app
```

Keep the terminal open while the application is running.

### 6. Open the dashboard

Visit the following URL in your browser:

http://127.0.0.1:5000

### 7. Access the connections API

The connection data endpoint is available at:

http://127.0.0.1:5000/api/connections

## Risk Scoring

NetWatch uses configurable, rule-based checks to assign risk scores to network connections.

| Risk Score | Risk Level | Interpretation |
|---|---|---|
| 0–19 | NORMAL | No significant configured warning was detected |
| 20–39 | SUSPICIOUS | One or more indicators require further review |
| 40–69 | THREAT | Stronger or combined warning indicators were detected |
| 70 and above | HIGH | A high score requires priority investigation |

Risk scores are intended to support investigation. They do not establish whether a connection is malicious.

A NORMAL classification does not guarantee that a connection is safe, and a higher score does not necessarily mean that an attack is occurring.

## Running the Tests

Run the automated tests from the project root:

```powershell
python -m pytest -v
```

The test suite covers detection rules, risk-scoring behavior, and expected classifications for different connection scenarios.

The current development environment has successfully run **85 tests**. Your results may vary if the code or dependencies change.

## Limitations

- Detection depends on the configured rules and the connection information available to the application.
- Some processes may not expose complete information.
- Legitimate applications can use unusual ports or exhibit unusual connection states.
- Rule-based scoring can produce false positives and may fail to identify threats that do not match its rules.
- A connection classified as NORMAL should not be considered automatically safe.
- NetWatch is an educational project and is not a replacement for a production security monitoring system.

## Future Improvements

Possible future enhancements include:

- Improving detection accuracy through additional validated rules.
- Adding clearer explanations for individual risk indicators.
- Improving dashboard filtering and connection details.
- Expanding automated tests for edge cases.
- Improving error handling and monitoring reliability.

## Disclaimer

NetWatch is developed for educational purposes and authorized monitoring of systems you own or have permission to monitor. Its alerts are indicators for further investigation, not definitive proof of malicious activity.

## Author

**GitHub:** [priyamvada-2804](https://github.com/priyamvada-2804)

**Repository:** [NetWatch](https://github.com/priyamvada-2804/net_watch)