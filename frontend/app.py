"""
Analysis Bot Frontend — Main App
─────────────────────────────────
Streamlit multi-page application entry point.
"""
import streamlit as st

st.set_page_config(
    page_title="Analysis Bot",
    page_icon="🔬",
    layout="wide",
    initial_sidebar_state="expanded"
)

st.title("🔬 Analysis Bot — Endpoint Forensics & Malware Analysis")

st.markdown("""
### Welcome to the Analysis Bot Dashboard

This application provides **real-time endpoint forensics** and **malware detection** capabilities.

**Features:**
- 🔍 Deep endpoint telemetry collection (processes, network, files, logs, configurations, etc.)
- 🤖 LLM-powered analysis across 8 forensic domains
- 🦠 Deterministic malware signature detection (EICAR, custom patterns)
- 🎯 MITRE ATT&CK mapping and threat actor profiling
- 📊 Executive summaries and remediation recommendations

---

### Getting Started

1. **Use the sidebar** to navigate to Endpoint Analysis
2. **Configure your target** (local machine or remote SSH/WinRM endpoint)
3. **Start a scan** and monitor progress in real-time
4. **Review findings** including malware detections, process anomalies, and attack indicators

---

### Key Improvements (Latest Build)

✅ **Enhanced EICAR Detection**
- Deterministic signature matching for EICAR test files
- Fallback detection even if LLM analysis is incomplete
- Automatic risk escalation for confirmed malware signatures

✅ **Faster Collection**
- Optimized telemetry gathering
- Concurrent analysis processing

---

**Need help?** Check the sidebar for the Endpoint Analysis page.
""")
