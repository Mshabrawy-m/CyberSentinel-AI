import streamlit as st
from streamlit.errors import StreamlitSecretNotFoundError

from core.repositories.session import ai_enabled
from ui.auth_gate import render_passcode_gate
from ui.theme.styles import load_styles

st.set_page_config(layout="wide", initial_sidebar_state="expanded")

try:
    configured_passcode = st.secrets.get("APP_PASSCODE")
except StreamlitSecretNotFoundError:
    configured_passcode = None

if isinstance(configured_passcode, str) and configured_passcode:
    if not render_passcode_gate(configured_passcode):
        st.stop()
else:
    st.caption("Passcode gate is off (no APP_PASSCODE configured)")

load_styles()

pages = {
    "Assess": [
        st.Page(
            "ui/pages/overview.py",
            title="Overview",
            url_path="overview",
            icon=":material/home:",
            help="See the next step for the current assessment workspace.",
        ),
        st.Page(
            "ui/pages/projects.py",
            title="Projects",
            url_path="projects",
            icon=":material/folder:",
            help="Manage projects that group authorized assets and evidence.",
        ),
        st.Page(
            "ui/pages/assets.py",
            title="Assets",
            url_path="assets",
            icon=":material/database:",
            help="Track systems authorized for assessment and their criticality.",
        ),
        st.Page(
            "ui/pages/pentest.py",
            title="Pentest",
            url_path="pentest",
            icon=":material/upload:",
            help="Import results from an authorized Nmap or ZAP assessment.",
        ),
        st.Page(
            "ui/pages/vulnerabilities.py",
            title="Vulnerabilities",
            url_path="vulnerabilities",
            icon=":material/warning:",
            help="Review normalized vulnerability findings and remediation priority.",
        ),
    ],
    "Detect": [
        st.Page(
            "ui/pages/soc_logs.py",
            title="SOC Logs",
            url_path="soc-logs",
            icon=":material/list_alt:",
            help="Normalize security logs for rule-based investigation.",
        ),
        st.Page(
            "ui/pages/detections.py",
            title="Detections",
            url_path="detections",
            icon=":material/query_stats:",
            help="Run deterministic rules against normalized events.",
        ),
        st.Page(
            "ui/pages/alerts.py",
            title="Alerts",
            url_path="alerts",
            icon=":material/error:",
            help="Triage evidence-linked alerts produced by detections.",
        ),
        st.Page(
            "ui/pages/incidents.py",
            title="Incidents",
            url_path="incidents",
            icon=":material/warning:",
            help="Group related alerts into a reviewable incident timeline.",
        ),
    ],
    "Analyze": [
        st.Page(
            "ui/pages/mitre.py",
            title="MITRE",
            url_path="mitre",
            icon=":material/search:",
            help="Map findings and alerts to ATT&CK techniques.",
        ),
        st.Page(
            "ui/pages/red_to_blue.py",
            title="Red-to-Blue",
            url_path="red-to-blue",
            icon=":material/analytics:",
            help="Compare assessment findings with asset-bound SOC evidence.",
        ),
        st.Page(
            "ui/pages/ai_agents.py",
            title="AI Agents",
            url_path="ai-agents",
            icon=":material/query_stats:",
            help="Request optional analysis grounded in imported evidence.",
        ),
    ],
    "Output": [
        st.Page(
            "ui/pages/reports.py",
            title="Reports",
            url_path="reports",
            icon=":material/description:",
            help="Export a traceable summary of project security evidence.",
        ),
        st.Page(
            "ui/pages/settings.py",
            title="Settings",
            url_path="settings",
            icon=":material/settings:",
            help="Review settings used by this local workspace.",
        ),
        st.Page(
            "ui/pages/audit_log.py",
            title="Audit Log",
            url_path="audit-log",
            icon=":material/history:",
            help="Review read-only, timestamped project actions.",
        ),
    ],
}

page = st.navigation(pages, position="sidebar")
with st.container(horizontal=True, gap="medium"):
    st.caption("Data is not saved on the server. Export your project bundle.")
    st.caption("Use synthetic or sanitized data only.")
if ai_enabled():
    st.caption("AI is on. Redacted evidence summaries may be sent to Groq.")
page.run()
