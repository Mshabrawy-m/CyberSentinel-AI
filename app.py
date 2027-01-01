import streamlit as st
from streamlit.errors import StreamlitSecretNotFoundError

from ui.auth_gate import render_passcode_gate
from ui.theme.styles import load_styles

st.set_page_config(layout="wide", initial_sidebar_state="auto")

try:
    configured_passcode = st.secrets.get("APP_PASSCODE")
except StreamlitSecretNotFoundError:
    configured_passcode = None

passcode_configured = isinstance(configured_passcode, str) and bool(configured_passcode)
st.session_state["app.passcode_configured"] = passcode_configured

if passcode_configured:
    if not render_passcode_gate(configured_passcode):
        st.stop()

load_styles()

with st.sidebar:
    st.markdown(
        '<div class="cs-wordmark"><div class="cs-wordmark-name">CyberSentinel AI</div>'
        '<div class="cs-wordmark-tagline">Evidence-based security analysis</div></div>',
        unsafe_allow_html=True,
    )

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
            icon=":material/bug_report:",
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
            icon=":material/radar:",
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
            icon=":material/assignment_turned_in:",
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
            icon=":material/smart_toy:",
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

st.navigation(pages, position="sidebar").run()
