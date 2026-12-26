import subprocess
import xml.etree.ElementTree as ET
from pathlib import Path


CONFIG_PATH = Path(
    r"C:\Program Files (x86)\ossec-agent\ossec.conf"
)


def collect_wazuh_status():
    status = {
        "service": "WazuhSvc",
        "service_state": "Unknown",
        "startup_mode": "Unknown",
        "process_id": None,
        "manager_ip": "Unknown",
        "manager_port": "Unknown",
        "protocol": "Unknown",
        "agent_name": "Unknown"
    }

    # Read Wazuh configuration
    try:
        root = ET.parse(CONFIG_PATH).getroot()

        status["manager_ip"] = (
            root.findtext("./client/server/address")
            or "Unknown"
        )
        status["manager_port"] = (
            root.findtext("./client/server/port")
            or "1514"
        )
        status["protocol"] = (
            root.findtext("./client/server/protocol")
            or "Unknown"
        )
        status["agent_name"] = (
            root.findtext("./client/enrollment/agent_name")
            or "Unknown"
        )

    except (OSError, ET.ParseError) as error:
        status["config_error"] = str(error)

    # Read Windows service status
    command = (
        "Get-CimInstance Win32_Service "
        "-Filter \"Name='WazuhSvc'\" | "
        "Select-Object State, StartMode, ProcessId | "
        "ConvertTo-Json -Compress"
    )

    try:
        result = subprocess.run(
            ["powershell.exe", "-NoProfile", "-Command", command],
            capture_output=True,
            text=True,
            timeout=15
        )

        if result.returncode == 0 and result.stdout.strip():
            import json
            service = json.loads(result.stdout)

            status["service_state"] = service.get(
                "State", "Unknown"
            )
            status["startup_mode"] = service.get(
                "StartMode", "Unknown"
            )
            status["process_id"] = service.get("ProcessId")

        else:
            status["service_error"] = result.stderr.strip()

    except (subprocess.TimeoutExpired, OSError) as error:
        status["service_error"] = str(error)

    return status