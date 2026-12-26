import json
from pathlib import Path
from collections import Counter

import streamlit as st
import pandas as pd

REPORT = Path("reports/security_report.json")

st.set_page_config(
    page_title="AI Defense Center",
    page_icon="🛡️",
    layout="wide"
)

st.markdown("""
<style>
.stApp {
    background: #0b1120;
    color: #e5e7eb;
}
[data-testid="stMetric"] {
    background: #151f32;
    padding: 18px;
    border: 1px solid #26364f;
    border-radius: 12px;
}
h1, h2, h3 {
    color: #60a5fa;
}
</style>
""", unsafe_allow_html=True)

st.title("🛡️ AI DEFENSE CENTER")
st.caption("Security Monitoring | Wazuh Integration | Threat Analysis")

if not REPORT.exists():
    st.error("Security report not found. Run: python -m src.main")
    st.stop()

try:
    report = json.loads(REPORT.read_text(encoding="utf-8"))
except (json.JSONDecodeError, OSError) as error:
    st.error(f"Cannot read security report: {error}")
    st.stop()

alerts = report.get("alerts", [])
severity = report.get("severity_summary", {})
wazuh_status = report.get("wazuh_status", {})

st.divider()
st.subheader("Security Overview")

c1, c2, c3, c4 = st.columns(4)
c1.metric("Total Alerts", report.get("total_alerts_analyzed", 0))
c2.metric("Wazuh Alerts", report.get("wazuh_alerts_collected", 0))
c3.metric("Honeypot Alerts", report.get("honeypot_alerts", 0))
c4.metric("Windows Events", report.get("events_collected", 0))

st.divider()
st.subheader("Severity Distribution")

col1, col2, col3, col4 = st.columns(4)
col1.metric("Critical", severity.get("CRITICAL", 0))
col2.metric("High", severity.get("HIGH", 0))
col3.metric("Medium", severity.get("MEDIUM", 0))
col4.metric("Low", severity.get("LOW", 0))

left, right = st.columns(2)

with left:
    st.subheader("Alert Severity Chart")
    if severity:
        chart_data = pd.DataFrame({
            "Severity": list(severity.keys()),
            "Count": list(severity.values())
        }).set_index("Severity")
        st.bar_chart(chart_data)
    else:
        st.info("No severity data available.")

with right:
    st.subheader("AI Analysis Status")
    ai_status = report.get("ai_status_summary", {})
    if ai_status:
        st.bar_chart(pd.DataFrame({
            "Count": ai_status
        }))
    else:
        st.info("No AI analysis data available.")

st.divider()
st.subheader("Wazuh Agent Status")

service_state = wazuh_status.get("service_state", "Unknown")
if service_state == "Running":
    st.success("Wazuh Agent: RUNNING")
else:
    st.warning(f"Wazuh Agent: {service_state}")

st.write("Manager IP:", wazuh_status.get("manager_ip", "Unknown"))
st.write("Agent Name:", wazuh_status.get("agent_name", "Unknown"))
st.write("Manager Port:", wazuh_status.get("manager_port", "Unknown"))

st.divider()
st.subheader("Honeypot Detection")

honeypot_alerts = [
    alert for alert in alerts
    if str(alert.get("rule_id")) == "100101"
]

if honeypot_alerts:
    st.warning(f"{len(honeypot_alerts)} Honeypot event(s) detected")
    st.dataframe(pd.DataFrame(honeypot_alerts), use_container_width=True)
else:
    st.info("No Honeypot events found in the current report.")

st.divider()
st.subheader("Latest Security Alerts")

if alerts:
    df = pd.DataFrame(alerts)

    search = st.text_input("Search alerts", placeholder="Search by rule, description, IP...")
    if search:
        mask = df.astype(str).apply(
            lambda column: column.str.contains(search, case=False, na=False)
        ).any(axis=1)
        df = df[mask]

    st.dataframe(df.tail(100), use_container_width=True, height=400)
else:
    st.info("No alerts available.")

st.caption(f"Last report generated: {report.get('generated_at', 'Unknown')}")
st.caption("AI Defense Agent | Local Security Dashboard")
