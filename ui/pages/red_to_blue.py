"""Review deterministic correlations and record analyst decisions."""

from datetime import UTC, datetime, time

import pandas as pd
import streamlit as st

from core.models import (
    Alert,
    Asset,
    AuditLog,
    Correlation,
    CorrelationState,
    Finding,
    FindingKind,
    Project,
    SecurityEvent,
)
from core.repositories.session import session_repository
from modules.correlation.coverage import analyze_coverage
from modules.correlation.service import CorrelationService
from modules.soc.event_store import EventStore
from ui.components import (
    correlation_chip,
    data_table,
    empty_state,
    evidence_ref,
    page_header,
    provenance_label,
)
from ui.theme.tokens import CORRELATION_STATE_COLORS
from ui.validation import validation_message

page_header(
    "Red-to-Blue", "Compare assessment findings with asset-bound SOC evidence.", key="red-to-blue"
)
st.caption("Scores are heuristics, not probabilities. Scenario results use self-authored fixtures.")
projects = session_repository(Project).list()
if not projects:
    empty_state("No correlation can be assessed. Import a finding and bind its asset's log source.")
    st.stop()

project_by_id = {project.id: project for project in projects}
project_id = st.selectbox(
    "Project", list(project_by_id), format_func=lambda key: project_by_id[key].name,
    key="correlation-project",
)
project = project_by_id[project_id]
asset_ids = {
    asset.id for asset in session_repository(Asset).list() if asset.project_id == project_id
}
finding_repo = session_repository(Finding)
correlation_repo = session_repository(Correlation)
service = CorrelationService(finding_repo, correlation_repo, session_repository(AuditLog))
findings = sorted(
    (
        finding
        for finding in finding_repo.list()
        if finding.asset_id in asset_ids and finding.kind != FindingKind.OBSERVATION
    ),
    key=lambda finding: finding.id,
)
st.caption("Informational observations are excluded from vulnerability correlation.")
if not findings:
    empty_state("No correlation can be assessed. Import a finding and bind its asset's log source.")
    st.stop()

events = EventStore(session_repository(SecurityEvent)).dataframe_for_project(project_id)
alerts = [alert for alert in session_repository(Alert).list() if alert.asset_id in asset_ids]
coverage = {row.finding_id: row for row in analyze_coverage(findings, events, service.engine)}
st.caption(f"Analysis window is ±{project.analysis_window_days} days around each scan time.")
if st.button("Run correlation", type="primary", key="run-correlation"):
    with st.status("Reviewing asset-bound evidence…", expanded=False) as status:
        for finding in findings:
            service.run(finding, events, alerts, window_days=project.analysis_window_days)
        status.update(label="Correlation complete", state="complete")

results = {result.finding_id: result for result in correlation_repo.list()}
rows = []
for finding in findings:
    result = results.get(finding.id)
    rows.append({
        "id": finding.id,
        "finding": finding.title,
        "kind": finding.kind.value,
        "state": result.state.value if result else "not run",
        "score": result.score if result else None,
    })
frame = pd.DataFrame(rows)
colors = {state.value: color for state, color in CORRELATION_STATE_COLORS.items()}
styled = frame.style.map(
    lambda value: f"background-color: {colors[value]}22; color: #1E2127" if value in colors else "",
    subset=["state"],
)
st.dataframe(styled, hide_index=True, alt="Findings and their correlation states")

finding_by_id = {finding.id: finding for finding in findings}
selected_id = st.selectbox(
    "Finding detail", list(finding_by_id),
    format_func=lambda key: f"{key} · {finding_by_id[key].title}", key="correlation-finding",
)
finding = finding_by_id[selected_id]
st.subheader("Scan time")
st.caption(
    f"Recorded scan time: {finding.scan_at:%Y-%m-%d %H:%M UTC}"
    if finding.scan_at else "Scan time is unknown. Record it before scoring this finding."
)
with st.expander("Set scan time"):
    with st.form(f"scan-time-{finding.id}"):
        scan_date = st.date_input(
            "Scan date (UTC)", value=finding.scan_at.date() if finding.scan_at else None
        )
        scan_clock = st.time_input(
            "Scan time (UTC)", value=finding.scan_at.time() if finding.scan_at else time(0)
        )
        scan_actor = st.text_input("Analyst name *", value="analyst", key="scan-time-actor")
        if st.form_submit_button("Save scan time"):
            try:
                if scan_date is None:
                    raise ValueError("Select a scan date.")
                service.set_scan_time(
                    finding.id, datetime.combine(scan_date, scan_clock, UTC), actor=scan_actor
                )
                st.rerun()
            except ValueError as exc:
                st.error(validation_message(exc))

st.subheader("Source coverage")
source_coverage = coverage[finding.id]
st.caption(f"Mapped rules: {', '.join(source_coverage.rule_ids) or 'none reviewed'}.")
st.caption(
    f"Imported source types: {', '.join(source_coverage.available_sources) or 'none typed'}."
)
for blind_spot in source_coverage.blind_spots:
    st.text(blind_spot)
if not source_coverage.blind_spots:
    st.caption("No missing source types for the reviewed rule mappings.")

result = results.get(finding.id)
if result is None:
    empty_state("No correlation has been run for this finding. Run correlation to review evidence.")
    st.stop()

provenance_label("correlation v1", ai_generated=False, key="correlation-result")
correlation_chip(result.state)
st.caption(
    f"Score {result.score}/100 · {result.matched_event_count:,} related events · "
    f"{result.independent_source_count} independent source types."
)
st.subheader("Score breakdown")
breakdown = result.score_breakdown.model_dump()
data_table(
    pd.DataFrame([
        {"component": component.replace("_", " "), "points": points,
         "reason": result.component_reasons.get(component, "Gate did not pass.")}
        for component, points in breakdown.items()
    ]),
    alt="Correlation score components and reasons", id_column=None, key="correlation-breakdown",
)
if "gate" in result.component_reasons:
    st.caption(result.component_reasons["gate"])
for title, items in (("Known", result.known), ("Unknown", result.unknown),
                     ("Not proven", result.not_proven)):
    st.subheader(title)
    for item in items or ["No information recorded."]:
        st.text(item)

st.subheader("Evidence references")
for index, evidence_id in enumerate(result.evidence_ids):
    evidence_ref(evidence_id, key=f"correlation-evidence-{index}")
st.caption(f"Showing up to 50 of {result.matched_event_count:,} matched event references.")

can_approve = (
    result.state == CorrelationState.CORROBORATED
    and result.score >= service.engine.config.thresholds.confirmed
    and result.direct_indicator
)
st.subheader("Analyst decision")
if result.state == CorrelationState.CONFIRMED or can_approve:
    with st.form(f"correlation-decision-{result.id}"):
        actor = st.text_input("Analyst name *", value="analyst", key="correlation-actor")
        note = st.text_input("Decision reason *", key="correlation-reason")
        revoke = result.state == CorrelationState.CONFIRMED
        if st.form_submit_button("Revoke approval" if revoke else "Approve confirmation"):
            try:
                current = service.run(
                    finding, events, alerts, window_days=project.analysis_window_days
                )
                if current.id != result.id:
                    raise ValueError("Evidence changed. Review the updated correlation first.")
                if revoke:
                    service.revoke(result.id, actor=actor, note=note)
                else:
                    service.approve(result.id, actor=actor, note=note)
                st.rerun()
            except ValueError as exc:
                st.error(validation_message(exc))
else:
    st.caption("Confirmation requires a score of at least 80 and a direct indicator.")
