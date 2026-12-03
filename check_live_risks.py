
import requests

url = "http://127.0.0.1:5000/api/connections"

response = requests.get(url, timeout=30)
response.raise_for_status()
connections = response.json()

print("SUSPICIOUS CONNECTIONS")
print("=" * 70)

for c in connections:
    if c.get("risk_score", 0) >= 20:
        print({
            "remote_ip": c.get("remote_ip"),
            "remote_port": c.get("remote_port"),
            "process_name": c.get("process_name"),
            "traffic_type": c.get("traffic_type"),
            "status": c.get("status"),
            "destination_frequency": c.get("destination_frequency"),
            "process_destination_frequency": c.get(
                "process_destination_frequency"
            ),
            "risk_score": c.get("risk_score"),
            "risk_level": c.get("risk_level"),
            "risk_reasons": c.get("risk_reasons"),
        })
