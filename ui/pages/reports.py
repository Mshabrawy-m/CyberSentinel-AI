"""Generate traceable report artifacts from selected project records."""

import streamlit as st

from core.models import (
    AgentRun,
    Alert,
    Asset,
    Correlation,
    Evidence,
    Finding,
    Incident,
    Project,
    SecurityEvent,
)
from core.repositories.session import session_repository
from modules.alerts import group_alerts
from modules.reports.ai_sections import report_ai_sections
from modules.reports.export import csv_tables, report_json, share_safe_report
from modules.reports.model import REPORT_SECTIONS, ReportDocument, build_report
from ui.components import empty_state, page_header, provenance_label

_SECTION_LABELS = {
    "findings": "Findings by priority",
    "detections": "Detections and alert groups",
    "incidents": "Incidents",
    "red_to_blue": "Red-to-Blue results",
    "mitre_coverage": "MITRE coverage",
    "blind_spots": "Blind spots",
    "recommendations": "Recommendations",
    "evidence": "Evidence appendix",
    "methodology": "Methodology and limitations",
    "ai_sections": "Human-reviewed AI sections",
}
_GENERATED_KEY = "reports.generated"

page_header(
    "Reports",
    "Prepare traceable PDF, JSON, and table-level CSV exports from project evidence.",
    key="reports",
)
provenance_label(
    "deterministic report model; AI sections require human review",
    ai_generated=False,
    key="reports-source",
)

project_rows = sorted(
    session_repository(Project).list(),
    key=lambda item: (item.name.casefold(), item.id),
)
if not project_rows:
    empty_state("No projects are available. Create or import a project before generating a report.")
    st.stop()

project_by_id = {project.id: project for project in project_rows}
project_id = st.selectbox(
    "Project",
    options=list(project_by_id),
    format_func=lambda value: project_by_id[value].name,
    key="reports-project",
)
project = project_by_id[project_id]

assets = [
    asset for asset in session_repository(Asset).list()
    if asset.project_id == project_id
]
asset_ids = {asset.id for asset in assets}
findings = sorted(
    (finding for finding in session_repository(Finding).list() if finding.asset_id in asset_ids),
    key=lambda item: item.id,
)
finding_ids = {finding.id for finding in findings}
alerts = sorted(
    (alert for alert in session_repository(Alert).list() if alert.asset_id in asset_ids),
    key=lambda item: item.id,
)
alert_ids = {alert.id for alert in alerts}
correlations = sorted(
    (
        item for item in session_repository(Correlation).list()
        if item.finding_id in finding_ids
    ),
    key=lambda item: (item.finding_id, item.id),
)
incidents = sorted(
    (
        item for item in session_repository(Incident).list()
        if item.asset_id in asset_ids or alert_ids.intersection(item.alert_ids)
    ),
    key=lambda item: (item.created_at, item.id),
)
target_ids = finding_ids | {item.id for item in correlations}
agent_runs = [
    run for run in session_repository(AgentRun).list()
    if run.target_id in target_ids
]

event_repository = session_repository(SecurityEvent)
event_columns = event_repository.columnar(("project_id", "asset_id", "source_type"))
event_count = sum(project_key == project_id for project_key in event_columns["project_id"])

sections = st.multiselect(
    "Report sections",
    options=list(REPORT_SECTIONS),
    default=list(REPORT_SECTIONS),
    format_func=lambda value: _SECTION_LABELS[value],
    key="reports-sections",
)
mode = st.radio(
    "Export mode",
    options=("Full", "Share-safe"),
    horizontal=True,
    key="reports-mode",
)

st.subheader("Summary preview")
groups = group_alerts(alerts)
preview_metrics = (
    ("Assets", len(assets)),
    ("Findings", len(findings)),
    ("Imported events", event_count),
    ("Alerts", len(alerts)),
    ("Alert groups", len(groups)),
    ("Incidents", len(incidents)),
    ("Correlations", len(correlations)),
)
for column, (label, value) in zip(st.columns(len(preview_metrics)), preview_metrics, strict=True):
    column.metric(label, value)

pending_count = sum(run.review_status.value == "pending" for run in agent_runs)
rejected_count = sum(run.review_status.value == "rejected" for run in agent_runs)
if pending_count:
    st.caption(f"{pending_count} AI outputs pending review - not included.")
if rejected_count:
    st.caption(f"{rejected_count} rejected AI outputs - not included.")
excluded_sections = set(REPORT_SECTIONS) - set(sections)
if excluded_sections:
    excluded_labels = ", ".join(
        _SECTION_LABELS[section]
        for section in REPORT_SECTIONS
        if section in excluded_sections
    )
    st.caption(f"Sections excluded by selection: {excluded_labels}.")
else:
    st.caption("No report sections excluded by selection.")

if "ai_sections" in sections:
    reviewed_sections = report_ai_sections(agent_runs)
    if reviewed_sections:
        st.subheader("Human-reviewed AI sections")
        for section in reviewed_sections:
            st.caption(
                f"AI-generated · reviewed by {section.reviewed_by} on "
                f"{section.reviewed_at.date().isoformat()}"
            )
            with st.expander(f"{section.agent_type.capitalize()} · {section.target_id}"):
                st.json(section.output)
    elif not pending_count and not rejected_count:
        st.caption("No accepted or edited AI section is available for report inclusion.")
else:
    st.caption("Reviewed AI sections are excluded by selection.")

if st.button("Generate report", type="primary", key="reports-generate"):
    st.session_state.pop(_GENERATED_KEY, None)
    with st.status("Preparing report…", expanded=False) as status:
        import pandas as pd

        from modules.correlation.coverage import analyze_coverage
        from modules.mitre import load_mitre_service
        from modules.reports.pdf import render_pdf

        event_frame = pd.DataFrame(
            {
                "asset_id": [
                    asset_id for project_key, asset_id in zip(
                        event_columns["project_id"], event_columns["asset_id"], strict=True
                    )
                    if project_key == project_id
                ],
                "source_type": [
                    source_type
                    for project_key, source_type in zip(
                        event_columns["project_id"], event_columns["source_type"], strict=True
                    )
                    if project_key == project_id
                ],
            },
            columns=["asset_id", "source_type"],
        )
        coverage = load_mitre_service().coverage_matrix(findings, alerts)
        blind_spots = analyze_coverage(findings, event_frame)
        report = build_report(
            project=project,
            assets=assets,
            findings=findings,
            alerts=alerts,
            incidents=incidents,
            correlations=correlations,
            evidence=session_repository(Evidence).list(),
            agent_runs=agent_runs,
            mitre_coverage=coverage,
            blind_spots=blind_spots,
            included_sections=sections,
        )
        output_report = share_safe_report(report) if mode == "Share-safe" else report
        pdf_bytes = render_pdf(output_report)
        json_bytes = report_json(output_report)
        csv_files = csv_tables(output_report)
        st.session_state[_GENERATED_KEY] = {
            "context": (project_id, tuple(sorted(sections)), mode),
            "report": output_report,
            "pdf": pdf_bytes,
            "json": json_bytes,
            "csv": csv_files,
        }
        status.update(label="Report generated", state="complete")

generated = st.session_state.get(_GENERATED_KEY)
current_context = (project_id, tuple(sorted(sections)), mode)
if generated and generated["context"] == current_context:
    report: ReportDocument = generated["report"]
    st.subheader("Generated report")
    st.caption(f"Report ID: {report.report_id}")
    st.download_button(
        "Download PDF",
        data=generated["pdf"],
        file_name=f"report_{report.report_id[:12]}_{mode.casefold()}.pdf",
        mime="application/pdf",
        key="reports-download-pdf",
    )
    st.download_button(
        "Download JSON",
        data=generated["json"],
        file_name=f"report_{report.report_id[:12]}_{mode.casefold()}.json",
        mime="application/json",
        key="reports-download-json",
    )
    st.subheader("CSV tables")
    for filename, contents in generated["csv"].items():
        st.download_button(
            f"Download CSV - {filename.removesuffix('.csv')}",
            data=contents,
            file_name=f"{mode.casefold()}_{filename}",
            mime="text/csv",
            key=f"reports-download-{filename.removesuffix('.csv')}",
        )
elif generated:
    st.caption("Selections changed. Generate the report again to refresh these downloads.")
