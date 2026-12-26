import subprocess
import json


def collect_failed_logons(max_events=20):
    command = [
        "powershell.exe",
        "-NoProfile",
        "-Command",
        f"""
        Get-WinEvent -FilterHashtable @{{
            LogName='Security'
            Id=4625
        }} -MaxEvents {max_events} |
        Select-Object TimeCreated, Id, Message |
        ConvertTo-Json -Depth 3
        """
    ]

    result = subprocess.run(
        command,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace"
    )

    if result.returncode != 0:
        raise RuntimeError(result.stderr.strip())

    if not result.stdout.strip():
        return []

    events = json.loads(result.stdout)

    if isinstance(events, dict):
        events = [events]

    return events