import json
from pathlib import Path
from datetime import datetime, timezone
from collections import Counter

from src.collector.windows_logs import collect_failed_logons
from src.collector.wazuh_status import collect_wazuh_status
from src.collector.wazuh_alerts import collect_wazuh_alerts_from_manager
from src.detection.engine import detect_suspicious_activity
from src.ai.analyzer import analyze_alerts, analyze_wazuh_alerts


def main():
    print("=" * 55)
    print("                 AI DEFENSE AGENT")
    print("=" * 55)

    print("\n[1] Checking Wazuh Agent...")
    wazuh_status = collect_wazuh_status()
    for key, value in wazuh_status.items():
        print(f"{key:<16}: {value}")

    print("\n[2] Collecting Windows Security Events...")
    events = collect_failed_logons(100)
    print(f"Events collected: {len(events)}")

    print("\n[3] Detecting suspicious activity...")
    alerts = detect_suspicious_activity(events)
    print(f"Alerts detected: {len(alerts)}")

    print("\n[4] Collecting Wazuh alerts directly from Manager...")
    wazuh_alerts = collect_wazuh_alerts_from_manager(limit=200)
    print(f"Wazuh alerts collected: {len(wazuh_alerts)}")

    honeypot_count = sum(str(a.get("rule_id")) == "100101" for a in wazuh_alerts)
    print(f"Honeypot alerts: {honeypot_count}")

    print("\n[5] Analyzing alerts...")
    analyses = analyze_alerts(alerts) + analyze_wazuh_alerts(wazuh_alerts)

    severity_counts = Counter(a.get("severity", "UNKNOWN") for a in analyses)
    ai_status_counts = Counter(a.get("ai_status", "Not analyzed") for a in analyses)

    report = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "project": "AI Defense Agent",
        "wazuh_status": wazuh_status,
        "events_collected": len(events),
        "alerts_detected": len(alerts),
        "wazuh_alerts_collected": len(wazuh_alerts),
        "honeypot_alerts": honeypot_count,
        "total_alerts_analyzed": len(analyses),
        "severity_summary": dict(severity_counts),
        "ai_status_summary": dict(ai_status_counts),
        "alerts": analyses
    }

    Path("reports").mkdir(exist_ok=True)
    report_file = Path("reports/security_report.json")
    report_file.write_text(json.dumps(report, indent=4), encoding="utf-8")

    print("\n[6] Report saved successfully!")
    print(f"Location: {report_file.resolve()}")
    print("\n========== SECURITY SUMMARY ==========")
    print(f"Wazuh Service : {wazuh_status['service_state']}")
    print(f"Events        : {len(events)}")
    print(f"Windows Alerts: {len(alerts)}")
    print(f"Wazuh Alerts  : {len(wazuh_alerts)}")
    print(f"Honeypot      : {honeypot_count}")
    print(f"Total Analyzed: {len(analyses)}")
    print(f"Severity      : {dict(severity_counts)}")
    print(f"AI Status     : {dict(ai_status_counts)}")
    print("\nAI Defense Agent finished successfully.")


if __name__ == "__main__":
    main()
