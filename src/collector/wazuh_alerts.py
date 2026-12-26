import json
import os
import subprocess
from pathlib import Path


def collect_wazuh_alerts(file_path="wazuh_alerts.json"):
    path = Path(file_path)

    if not path.exists():
        raise FileNotFoundError(f"Wazuh alerts file not found: {path}")

    alerts = []

    with path.open("r", encoding="utf-8") as file:
        for line in file:
            if not line.strip():
                continue

            event = json.loads(line)
            rule = event.get("rule", {})
            data = event.get("data", {})
            agent = event.get("agent", {})

            win_data = data.get("win", {})
            eventdata = win_data.get("eventdata", {})

            source_ip = (
                data.get("srcip")
                or data.get("src_ip")
                or eventdata.get("ipAddress")
            )

            level = int(rule.get("level", 0))

            alerts.append({
                "source": "Wazuh",
                "timestamp": event.get("timestamp"),
                "rule_id": rule.get("id"),
                "rule_level": level,
                "severity": (
                    "CRITICAL" if level >= 12
                    else "HIGH" if level >= 8
                    else "MEDIUM" if level >= 5
                    else "LOW"
                ),
                "description": rule.get("description", "No description"),
                "agent_name": agent.get("name"),
                "source_ip": source_ip,
                "data": data
            })

    return alerts


def collect_wazuh_alerts_from_manager(limit=200):
    host = os.getenv("WAZUH_MANAGER_HOST")
    user = os.getenv("WAZUH_MANAGER_USER")

    if not host or not user:
        raise RuntimeError(
            "Set WAZUH_MANAGER_HOST and WAZUH_MANAGER_USER first."
        )

    result = subprocess.run(
        [
            "ssh",
            f"{user}@{host}",
            f"sudo -n tail -n {limit} /var/ossec/logs/alerts/alerts.json"
        ],
        capture_output=True,
        text=True,
        timeout=30
    )

    if result.returncode != 0:
        raise RuntimeError(result.stderr)

    temp_file = Path("wazuh_alerts_remote.json")

    try:
        temp_file.write_text(result.stdout, encoding="utf-8")
        return collect_wazuh_alerts(temp_file)
    finally:
        temp_file.unlink(missing_ok=True)
