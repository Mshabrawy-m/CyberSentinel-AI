import pandas as pd
import streamlit as st

from core.models import (
    Alert,
    Asset,
    AuditLog,
    Correlation,
    Finding,
    ImportHistory,
    Incident,
    Project,
    SecurityEvent,
)
from core.repositories.session import session_repository
from modules.overview import build_overview
from ui.components import data_table, empty_state, kpi_strip, page_header

page_header(
    "Overview",
    "Check what evidence is available, what remains missing, and where visibility is limited.",
    key="overview",
)
with st.expander("Go to", expanded=False):
    navigation_groups = {
        "Assess": (
            ("Projects", "ui/pages/projects.py"),
            ("Assets", "ui/pages/assets.py"),
            ("Pentest", "ui/pages/pentest.py"),
            ("Vulnerabilities", "ui/pages/vulnerabilities.py"),
        ),
        "Detect": (
            ("SOC Logs", "ui/pages/soc_logs.py"),
            ("Detections", "ui/pages/detections.py"),
            ("Alerts", "ui/pages/alerts.py"),
            ("Incidents", "ui/pages/incidents.py"),
        ),
        "Analyze": (
            ("MITRE", "ui/pages/mitre.py"),
            ("Red-to-Blue", "ui/pages/red_to_blue.py"),
            ("AI Agents", "ui/pages/ai_agents.py"),
        ),
        "Output": (
            ("Reports", "ui/pages/reports.py"),
            ("Settings", "ui/pages/settings.py"),
            ("Audit Log", "ui/pages/audit_log.py"),
        ),
    }
    columns = st.columns(len(navigation_groups))
    for column, (group, links) in zip(columns, navigation_groups.items(), strict=True):
        with column:
            st.caption(group)
            for label, page_path in links:
                st.page_link(page_path, label=label)

projects = session_repository(Project).list()
if not projects:
    empty_state("No project exists. Create a project and define its authorized assets to begin.")
    st.page_link(
        "ui/pages/projects.py",
        label="Create a project",
        icon=":material/folder:",
    )
    st.stop()

projects.sort(key=lambda project: (project.name.casefold(), project.id))
project_names = {project.id: project.name for project in projects}
project_id = st.selectbox(
    "Project",
    options=[project.id for project in projects],
    format_func=project_names.__getitem__,
    key="overview-project",
)
snapshot = build_overview(
    project_id,
    projects=session_repository(Project),
    assets=session_repository(Asset),
    findings=session_repository(Finding),
    events=session_repository(SecurityEvent),
    alerts=session_repository(Alert),
    incidents=session_repository(Incident),
    correlations=session_repository(Correlation),
    audit=session_repository(AuditLog),
    import_history=session_repository(ImportHistory),
)
if snapshot is None:
    st.error("The selected project is no longer available. Choose an existing project.")
    st.stop()

kpi_strip(
    [
        ("Assets", f"{len(snapshot.assets):,}"),
        ("Findings", f"{len(snapshot.findings):,}"),
        ("Events", f"{snapshot.event_count:,}"),
        ("Alerts", f"{len(snapshot.alerts):,}"),
        ("Incidents", f"{len(snapshot.incidents):,}"),
        ("Correlations", f"{len(snapshot.correlations):,}"),
    ]
)

st.subheader("Readiness")
data_table(
    pd.DataFrame(
        [
            {"Area": item.name, "Status": item.status, "Detail": item.detail}
            for item in snapshot.readiness
        ]
    ),
    alt="Project readiness showing available imports and missing steps",
    id_column=None,
    key="overview-readiness",
)

st.subheader("Detection blind spots")
if snapshot.blind_spots:
    st.caption(f"{len(snapshot.blind_spots):,} source or rule-mapping gap(s) found.")
    data_table(
        pd.DataFrame({"Blind spot": snapshot.blind_spots}),
        alt="Detection coverage gaps for the selected project's findings",
        id_column=None,
        key="overview-blind-spots",
    )
elif snapshot.findings:
    st.caption("No missing reviewed log sources were identified for the current finding mappings.")
else:
    empty_state("No pentest findings are available to assess detection coverage yet.")

st.subheader("Recent audit activity")
if snapshot.recent_audit:
    data_table(
        pd.DataFrame(
            [
                {
                    "Timestamp UTC": item.timestamp.strftime("%Y-%m-%d %H:%M:%S UTC"),
                    "Actor": item.actor,
                    "Action": item.action,
                    "Entity ID": item.entity_id or "—",
                    "Integrity": item.integrity_status,
                }
                for item in snapshot.recent_audit
            ]
        ),
        alt="The ten most recent audit actions for this project",
        id_column=None,
        key="overview-recent-audit",
    )
else:
    empty_state("No audit entries are linked to this project yet.")
