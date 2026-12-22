import pandas as pd
import streamlit as st

from logsentry import find_alerts, parse, parse_linux

st.set_page_config(page_title="LogSentry", page_icon="🛡️", layout="wide")
st.title("🛡️ LogSentry Dashboard")
st.caption("Upload an authentication log to detect brute-force activity. Use sample data only.")

fmt = st.radio("Log format", ["simple", "linux"], horizontal=True)
upload = st.file_uploader("Upload a log file", type=["log", "txt"])

if upload is None:
    st.info("Upload sample_auth.log (simple) or sample_auth_linux.log (linux).")
    st.stop()

lines = upload.getvalue().decode(errors="replace").splitlines()
entries, bad = parse_linux(lines) if fmt == "linux" else parse(lines)

if not entries:
    st.error("No valid lines found. Is the format right?")
    st.stop()

df = pd.DataFrame(entries)
failed = df[df["status"] == "FAILED"]
alerts = find_alerts(entries)

c1, c2, c3, c4 = st.columns(4)
c1.metric("Total logins", len(df))
c2.metric("Failed", len(failed))
c3.metric("Alerts", len(alerts))
c4.metric("Malformed lines", bad)

st.subheader("Failed logins per minute")
if failed.empty:
    st.write("No failed logins.")
else:
    per_minute = failed.set_index("time").resample("1min").size()
    st.bar_chart(per_minute)

st.subheader("Flagged IPs")
if alerts:
    st.dataframe(pd.DataFrame(alerts), use_container_width=True)
else:
    st.success("No suspicious activity found.")

st.subheader("Top IPs by failures")
st.bar_chart(failed["ip"].value_counts().head(5))
