def analyze_alert(alert):
    count = int(alert.get("count", 0))
    source_ip = alert.get("source_ip", "Unknown")

    if count >= 10:
        severity = "CRITICAL"
        recommendation = "Investigate the source IP and review related Windows Security Events."
    elif count >= 5:
        severity = "HIGH"
        recommendation = "Review repeated failed logins and verify whether the activity is legitimate."
    else:
        severity = "LOW"
        recommendation = "Monitor the activity and check the event details."

    return {
        "source_ip": source_ip,
        "attempts": count,
        "severity": severity,
        "ai_analysis": f"{count} failed login attempts detected from source {source_ip}.",
        "recommended_action": recommendation,
        "ai_status": "Local rule-based analysis"
    }


def analyze_alerts(alerts):
    return [analyze_alert(alert) for alert in alerts]


def analyze_wazuh_alerts(alerts):
    results = []

    for alert in alerts:
        level = int(alert.get("rule_level", 0))

        if level >= 12:
            severity = "CRITICAL"
        elif level >= 8:
            severity = "HIGH"
        elif level >= 5:
            severity = "MEDIUM"
        else:
            severity = "LOW"

        results.append({
            **alert,
            "severity": severity,
            "ai_analysis": f"Wazuh rule {alert.get('rule_id')} detected: {alert.get('description')}",
            "recommended_action": "Review the event details and verify whether the activity is legitimate. No automatic action taken.",
            "ai_status": "Local rule-based analysis"
        })

    return results
