"""Create and investigate incidents from deterministic alert groups."""

import pandas as pd
import streamlit as st
from pydantic import ValidationError

from core.models import Alert, AuditLog, Finding, Incident, SecurityEvent
from core.repositories.session import session_repository
from modules.alerts import group_alerts
from modules.incidents import IncidentService
from ui.components import data_table, empty_state, evidence_ref, page_header, severity_chip
from ui.validation import validation_message

page_header(
    "Incidents",
    "Group related alerts into a reviewable incident timeline.",
    key="incidents",
)
incident_repo = session_repository(Incident)
alert_repo = session_repository(Alert)
service = IncidentService(
    incident_repo,
    alert_repo,
    session_repository(SecurityEvent),
    session_repository(Finding),
    session_repository(AuditLog),
)
alerts = alert_repo.list()
if alerts:
    window = st.number_input(
        "Grouping window (minutes)", min_value=1, max_value=1440, value=30,
        key="incidents-window",
    )
    groups = group_alerts(alerts, window_minutes=int(window))
    if groups:
        group_by_id = {group.id: group for group in groups}
        with st.form("incident-create-from-group"):
            st.subheader("Create from an alert group")
            group_id = st.selectbox("Alert group", list(group_by_id), key="incident-source-group")
            title = st.text_input(
                "Incident title *", value="", max_chars=160, key="incident-create-title"
            )
            actor = st.text_input("Analyst *", value="analyst", key="incident-create-actor")
            if st.form_submit_button("Create incident"):
                try:
                    service.create_from_group(group_by_id[group_id], title=title, actor=actor)
                    st.success("Incident created from the selected alert group.")
                    st.rerun()
                except (ValueError, ValidationError) as exc:
                    st.error(validation_message(exc))
    else:
        st.caption("No alert group has both a source IP and an asset binding.")
    with st.form("incident-create-from-alerts"):
        st.subheader("Create from selected alerts")
        selected_alert_ids = st.multiselect(
            "Alerts", sorted(alert.id for alert in alerts), key="incident-selected-alerts"
        )
        selected_title = st.text_input(
            "Selected-alert incident title *", max_chars=160, key="incident-selected-title"
        )
        selected_actor = st.text_input(
            "Analyst *", value="analyst", key="incident-selected-actor"
        )
        if st.form_submit_button("Create from selected alerts"):
            try:
                service.create_from_alerts(
                    selected_alert_ids, title=selected_title, actor=selected_actor
                )
                st.success("Incident created from the selected alerts.")
                st.rerun()
            except (ValueError, ValidationError) as exc:
                st.error(validation_message(exc))
else:
    empty_state(
        "No alerts are available. Import logs and run detection before creating an incident."
    )

incidents = sorted(incident_repo.list(), key=lambda item: (item.created_at, item.id), reverse=True)
if not incidents:
    empty_state(
        "No incident is open. Review alerts and group related activity into an incident."
    )
    st.stop()

data_table(
    pd.DataFrame(
        [
            {
                "id": incident.id,
                "title": incident.title,
                "severity": incident.severity.value,
                "status": incident.status.value,
                "alerts": len(incident.alert_ids),
                "created": incident.created_at.strftime("%Y-%m-%d %H:%M:%S UTC"),
            }
            for incident in incidents
        ]
    ),
    alt="Incidents with status and alert counts",
    key="incidents-table",
)
incident_by_id = {incident.id: incident for incident in incidents}
selected_id = st.selectbox("Incident detail", list(incident_by_id), key="incident-detail-selection")
incident = incident_by_id[selected_id]
st.subheader(incident.title)
severity_chip(incident.severity)
st.caption(
    f"Status: {incident.status.value}. Asset: {incident.asset_id or 'multiple or unbound'}. "
    f"{len(incident.alert_ids)} linked alerts."
)
st.caption(f"Alert group: {incident.alert_group_id or 'selected alerts'}")

allowed = service.allowed_statuses(incident)
if allowed:
    with st.form(f"incident-status-{incident.id}"):
        target = st.selectbox(
            "New status", allowed, format_func=lambda value: value.value.replace("_", " ").title(),
            key=f"incident-status-target-{incident.id}",
        )
        status_actor = st.text_input(
            "Analyst", value="analyst", key=f"incident-status-actor-{incident.id}"
        )
        status_note = st.text_input("Status change note", key=f"incident-status-note-{incident.id}")
        if st.form_submit_button("Save incident status"):
            try:
                service.transition(
                    incident.id, target, actor=status_actor, note=status_note
                )
                st.success(f"Incident status changed to {target.value}.")
                st.rerun()
            except (ValueError, ValidationError) as exc:
                st.error(validation_message(exc))

with st.form(f"incident-note-{incident.id}"):
    note_actor = st.text_input(
        "Note author *", value="analyst", key=f"incident-note-actor-{incident.id}"
    )
    note_body = st.text_area(
        "Analyst note *", max_chars=1000, key=f"incident-note-body-{incident.id}"
    )
    if st.form_submit_button("Add analyst note"):
        try:
            service.add_note(incident.id, actor=note_actor, body=note_body)
            st.success("Analyst note added to the incident timeline.")
            st.rerun()
        except (ValueError, ValidationError) as exc:
            st.error(validation_message(exc))

st.subheader("Timeline")
timeline = service.timeline(incident.id)
if not timeline:
    empty_state("No linked alert events or analyst notes are available for this incident.")
else:
    for index, entry in enumerate(timeline):
        st.caption(
            f"{entry.timestamp:%Y-%m-%d %H:%M:%S UTC} · {entry.kind.capitalize()} · "
            f"{entry.record_id}"
        )
        st.text(entry.summary)
        if entry.evidence_id:
            evidence_ref(entry.evidence_id, key=f"incident-evidence-{index}")

findings = service.related_findings(incident.id)
st.subheader("Related findings on this asset")
if findings:
    data_table(
        pd.DataFrame(
            [{"id": finding.id, "kind": finding.kind.value, "title": finding.title,
              "severity": finding.severity.value}
             for finding in findings]
        ),
        alt="Findings linked to the incident asset",
        key="incident-related-findings",
    )
else:
    empty_state("No findings are linked to this incident asset.")
