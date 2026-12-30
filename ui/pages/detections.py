"""Run project-bound deterministic detection rules and review their alerts."""

import pandas as pd
import streamlit as st

from core.memory import release_memory
from core.models import Alert, Project, SecurityEvent, Severity
from core.repositories.session import session_repository
from modules.detection import DetectionEngine, parse_ioc_list
from modules.detection.loader import load_rules
from modules.soc.event_store import EventStore
from ui.components import (
    data_table,
    empty_state,
    evidence_ref,
    kpi_strip,
    page_header,
    provenance_label,
    severity_chip,
)
from ui.validation import validation_message

page_header(
    "Detections",
    "Run deterministic rules against normalized events and inspect the evidence windows.",
    key="detections",
)
project_repo = session_repository(Project)
projects = project_repo.list()
if not projects:
    empty_state("No project is available. Create a project and bind a normalized log source.")
    st.stop()

project_by_id = {project.id: project for project in projects}
project_id = st.selectbox(
    "Project",
    list(project_by_id),
    format_func=lambda value: project_by_id[value].name,
    key="detection-project",
)
project = project_by_id[project_id]

with st.expander("R011 project settings", expanded=False):
    with st.form("detection-project-settings"):
        prefixes_text = st.text_input(
            "Admin path prefixes (comma separated)",
            value=", ".join(project.admin_path_prefixes),
        )
        hours = st.columns(2)
        start_hour = hours[0].number_input(
            "Allowed hours start", min_value=0, max_value=23, value=project.allowed_hours_start
        )
        end_hour = hours[1].number_input(
            "Allowed hours end", min_value=0, max_value=23, value=project.allowed_hours_end
        )
        if st.form_submit_button("Save R011 settings"):
            prefixes = [value.strip() for value in prefixes_text.split(",") if value.strip()]
            if not prefixes or any(not value.startswith("/") for value in prefixes):
                st.error("Enter one or more admin path prefixes beginning with /.")
            else:
                project.admin_path_prefixes = prefixes
                project.allowed_hours_start = int(start_hour)
                project.allowed_hours_end = int(end_hour)
                project_repo.save(project)
                st.success("R011 settings saved for this project.")

rules = load_rules("data/rules")
enabled_ids = [rule.id for rule in rules]
with st.expander("Rules and configured thresholds", expanded=False):
    data_table(
        pd.DataFrame(
            [
                {
                    "id": rule.id,
                    "name": rule.name,
                    "severity": rule.severity.value,
                    "threshold": (
                        f"{rule.detection.threshold.count} / {rule.detection.threshold.window}"
                        if rule.detection.threshold
                        else "sequence"
                    ),
                    "enabled": True,
                }
                for rule in rules
            ]
        ),
        alt="Configured detection rules and thresholds",
        id_column="id",
        key="detection-rule-list",
    )
    enabled_ids = st.multiselect(
        "Enabled rules",
        [rule.id for rule in rules],
        default=[rule.id for rule in rules],
        key="detection-enabled-rules",
    )
event_store = EventStore(session_repository(SecurityEvent))
event_count = event_store.count_for_project(project_id)
if not event_count:
    empty_state("No normalized events are bound to this project. Import logs and select an asset.")
else:
    ioc_upload = st.file_uploader(
        "Optional IOC list for R012 (one IP address per line)",
        type=["txt"],
        key="detection-ioc-upload",
    )
    if st.button("Run detection", type="primary", key="run-detection"):
        try:
            iocs = parse_ioc_list(ioc_upload.getvalue()) if ioc_upload else None
            enabled_rule_set = set(enabled_ids)
            columns = DetectionEngine.required_event_columns(rules, enabled_rule_set)
            frame = event_store.dataframe_for_project(project_id, columns=columns)
            with st.status("Running enabled rules…", expanded=True) as status:
                result = DetectionEngine().run(
                    frame,
                    rules,
                    enabled_rule_ids=enabled_rule_set,
                    ioc_ips=iocs,
                    timezone_name=project.timezone,
                    admin_path_prefixes=project.admin_path_prefixes,
                    allowed_hours_start=project.allowed_hours_start,
                    allowed_hours_end=project.allowed_hours_end,
                )
                alert_repo = session_repository(Alert)
                for alert in result.alerts:
                    alert_repo.save(alert)
                st.write(f"Evaluated {event_count:,} normalized events.")
                status.update(label="Detection run complete", state="complete")
            st.session_state["detection.last_result"] = result
            del frame
            release_memory()
        except ValueError as exc:
            st.error(validation_message(exc))

result = st.session_state.get("detection.last_result")
if result is not None:
    by_rule = {rule.id: 0 for rule in rules}
    by_severity = {severity.value: 0 for severity in Severity}
    for alert in result.alerts:
        by_rule[alert.rule_id] = by_rule.get(alert.rule_id, 0) + 1
        by_severity[alert.severity.value] += 1
    kpi_strip(
        [
            ("Alerts", f"{len(result.alerts):,}"),
            ("Suppressed assessment activity", f"{result.suppressed_count:,}"),
            ("Not applicable", f"{len(result.not_applicable):,}"),
        ]
    )
    st.subheader("Alerts by rule")
    data_table(
        pd.DataFrame(
            [
                {"id": rule_id, "alerts": count}
                for rule_id, count in by_rule.items()
            ]
        ),
        alt="Alert counts by detection rule",
        key="detection-alerts-by-rule",
    )
    st.subheader("Alerts by severity")
    data_table(
        pd.DataFrame([{"severity": name, "alerts": count} for name, count in by_severity.items()]),
        alt="Alert counts by severity",
        id_column=None,
        key="detection-alerts-by-severity",
    )
    if result.not_applicable:
        st.subheader("Not applicable rules")
        for rule_id, reason in sorted(result.not_applicable.items()):
            st.caption(f"{rule_id}: {reason}")
    if not result.alerts:
        empty_state("No rule thresholds were met. Review imports and enabled rule settings.")
    else:
        st.subheader("Alert evidence windows")
        alert_frame = pd.DataFrame(
            [
                {
                    "id": alert.id,
                    "rule": alert.rule_id,
                    "severity": alert.severity.value,
                    "events": alert.total_count,
                    "window start": alert.window_start.strftime("%Y-%m-%d %H:%M:%S UTC"),
                    "window end": alert.window_end.strftime("%Y-%m-%d %H:%M:%S UTC"),
                }
                for alert in result.alerts
            ]
        )
        data_table(
            alert_frame,
            alt="Deterministic alerts with event windows",
            key="detection-alerts",
        )
        alert_by_id = {alert.id: alert for alert in result.alerts}
        selected = st.selectbox("Alert detail", list(alert_by_id), key="detection-alert-detail")
        alert = alert_by_id[selected]
        provenance_label(
            f"rule {alert.rule_id} v{alert.rule_version}",
            ai_generated=False,
            key="detection-alert-provenance",
        )
        severity_chip(alert.severity)
        st.caption(f"Group: {alert.group_key}; matched {alert.total_count} events.")
        for index, event_id in enumerate(alert.event_ids):
            evidence_ref(event_id, key=f"detection-event-{index}")
