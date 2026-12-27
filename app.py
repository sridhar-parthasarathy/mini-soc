import streamlit as st
import pandas as pd
from detection import detect_threats

st.set_page_config(
    page_title="Mini SOC",
    page_icon="🛡️",
    layout="wide"
)

st.markdown("""
<style>
    .block-container {
        padding-top: 2rem;
        padding-bottom: 2rem;
    }

    [data-testid="stMetric"] {
        background-color: #111827;
        border: 1px solid #253247;
        padding: 20px;
        border-radius: 12px;
    }

    [data-testid="stMetricValue"] {
        color: #38BDF8;
        font-weight: 700;
    }

    [data-testid="stSidebar"] {
        border-right: 1px solid #253247;
    }

    .stDownloadButton button {
        border-radius: 8px;
        border: 1px solid #38BDF8;
    }
</style>
""", unsafe_allow_html=True)

st.title("🛡️ Mini SOC")
st.caption("Security Operations | Authentication Threat Detection")

# Configuration sidebar
st.sidebar.header("Detection Settings")

threshold = st.sidebar.slider(
    "Detection Threshold", 3, 10, 6
)

window = st.sidebar.slider(
    "Detection Window (seconds)", 40, 400, 80
)

uploaded = st.sidebar.file_uploader(
    "Upload Authentication Logs",
    type=["csv"]
)

# Load and validate logs
try:
    logs = pd.read_csv(
        uploaded if uploaded is not None else "sample_logs.csv"
    )

    required = {
        "timestamp", "ip_address", "username", "status"
    }

    if not required.issubset(logs.columns):
        st.error("CSV is missing required columns.")
        st.stop()

    logs["timestamp"] = pd.to_datetime(logs["timestamp"])

    if logs[list(required)].isna().any().any():
        st.error("Logs contain missing values.")
        st.stop()

    if not logs["status"].isin(["Success", "Failed"]).all():
        st.error("Status must be Success or Failed.")
        st.stop()

except Exception as error:
    st.error(f"Unable to read logs: {error}")
    st.stop()

# Analyse logs
successful = logs[logs["status"] == "Success"]
failed = logs[logs["status"] == "Failed"]

alerts = detect_threats(logs, threshold, window)

high = alerts[alerts["Severity"] == "High"]

# Dashboard metrics
a, b, c, d, e = st.columns(5)

a.metric("Total Events", len(logs))
b.metric("Successful Logins", len(successful))
c.metric("Failed Logins", len(failed))
d.metric("Security Alerts", len(alerts))
e.metric("High Severity", len(high))

st.divider()

# Alert monitoring
st.subheader("Security Alerts")

if alerts.empty:
    st.success("No alerts triggered by the current rules.")
else:
    for _, alert in alerts.iterrows():
        message = (
            f"{alert['Threat']} | "
            f"{alert['Source']} | "
            f"{alert['Details']}"
        )

        if alert["Severity"] == "High":
            st.error(message)
        else:
            st.warning(message)

# Charts
left, right = st.columns(2)

with left:
    st.subheader("Authentication Activity")
    st.bar_chart(logs["status"].value_counts())

with right:
    st.subheader("Failed Attempts by IP")
    st.bar_chart(failed.groupby("ip_address").size())

# Incident report
st.subheader("Incident Report")
st.dataframe(alerts, use_container_width=True)

st.download_button(
    "Download Security Report",
    alerts.to_csv(index=False),
    file_name="security_report.csv",
    mime="text/csv"
)

# Raw logs
st.subheader("Authentication Logs")
st.dataframe(logs, use_container_width=True)

st.caption(
    "Mini SOC | Rule-based detection | Educational project"
)
