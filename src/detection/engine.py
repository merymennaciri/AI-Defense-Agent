
from collections import Counter


def detect_suspicious_activity(events, threshold=5):
    alerts = []
    ip_counts = Counter()

    for event in events:
        message = event.get("Message", "")

        if event.get("Id") != 4625:
            continue

        for line in message.splitlines():
            if "Source Network Address:" in line:
                ip = line.split(":", 1)[1].strip()

                if ip and ip not in ("-", "127.0.0.1", "::1"):
                    ip_counts[ip] += 1

    for ip, count in ip_counts.items():
        if count < threshold:
            continue

        if count >= 10:
            severity = "CRITICAL"
        elif count >= 5:
            severity = "HIGH"
        else:
            severity = "LOW"

        alerts.append({
            "type": "Multiple Failed Logons",
            "source_ip": ip,
            "count": count,
            "severity": severity,
            "description": (
                f"{count} failed logons detected "
                f"from source IP {ip}."
            )
        })

    return alerts
