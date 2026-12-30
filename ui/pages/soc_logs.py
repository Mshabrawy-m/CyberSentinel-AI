"""Map, preview, and import structured security event logs."""

from datetime import datetime

import pandas as pd
import streamlit as st

from core.ids import content_hash
from core.models import Asset, AuditLog, LogFieldMapping, LogSourceType, Project, SecurityEvent
from core.repositories.session import session_repository, session_value, set_session_value
from modules.soc.event_store import PROJECT_EVENT_CAP, EventLimitError, EventStore
from modules.soc.parsers.common import EventImportResult, invalid_report_csv
from modules.soc.service import SocLogService
from ui.components import data_table, empty_state, kpi_strip, page_header
from ui.validation import validation_message

_PENDING_KEY = "soc.pending.import"
_FIELDS = (
    "ts", "src_ip", "dest_ip", "dest_port", "user", "method", "uri", "status", "ua",
    "action", "outcome",
)
_FORMATS = {
    "Apache/Nginx Combined Log Format": "clf",
    "CSV": "csv",
    "JSON": "json",
    "NDJSON": "ndjson",
    "Linux auth.log": "auth_log",
}


def _format_bytes(value: int) -> str:
    if value < 1024:
        return f"{value:,} B"
    if value < 1024 * 1024:
        return f"{value / 1024:.1f} KiB"
    return f"{value / (1024 * 1024):.1f} MiB"


page_header(
    "SOC Logs",
    "Normalize security logs and bind each source to one project asset.",
    key="soc-logs",
)
import_notice = session_value("soc.import.notice")
if isinstance(import_notice, str):
    st.success(import_notice)
    set_session_value("soc.import.notice", None)
project_repo = session_repository(Project)
asset_repo = session_repository(Asset)
event_store = EventStore(session_repository(SecurityEvent))
service = SocLogService(
    projects=project_repo,
    assets=asset_repo,
    field_mappings=session_repository(LogFieldMapping),
    event_store=event_store,
    audit_logs=session_repository(AuditLog),
)
projects = project_repo.list()

if not projects:
    empty_state("No project exists. Create a project before importing security logs.")
else:
    project_labels = {project.id: project.name for project in projects}
    project_id = st.selectbox(
        "Project",
        list(project_labels),
        format_func=lambda value: project_labels[value],
        key="soc-project",
    )
    project_events = event_store.list_for_project(project_id)
    activity_count = sum("assessment_activity" in event.tags for event in project_events)
    other_count = len(project_events) - activity_count
    if project_events:
        kpi_strip(
            [
                ("Total events", f"{len(project_events):,}"),
                ("Assessment activity", f"{activity_count:,}"),
                ("Other events", f"{other_count:,}"),
            ]
        )
    else:
        empty_state(
            "No log events are stored for this project. Import a log and bind it to an asset."
        )
    assets = [asset for asset in asset_repo.list() if asset.project_id == project_id]
    if not assets:
        empty_state(
            "No asset belongs to this project. Register an asset before binding a log source."
        )
    else:
        asset_labels = {asset.id: asset.name for asset in assets}
        asset_id = st.selectbox(
            "Bind log source to asset",
            list(asset_labels),
            format_func=lambda value: asset_labels[value],
            key="soc-asset",
        )
        format_label = st.selectbox("Log format", list(_FORMATS), key="soc-format")
        log_format = _FORMATS[format_label]
        uploaded = st.file_uploader(
            "Log file",
            type=["csv", "json", "ndjson", "jsonl", "log", "txt"],
            max_upload_size=20,
            key="soc-upload",
        )
        raw = uploaded.getvalue() if uploaded is not None else None
        mapping: dict[str, str] = {}
        source_type = None
        columns: list[str] = []
        if raw is not None and log_format not in {"auth_log", "clf"}:
            source_type = st.selectbox(
                "Log source type for correlation",
                [None, *LogSourceType],
                format_func=lambda value: value.value.replace("_", " ") if value else "Unspecified",
                key="soc-source-type",
            )
            try:
                columns = service.columns(raw, log_format)
            except ValueError as exc:
                st.error(validation_message(exc))
            saved = service.field_mapping(project_id, log_format)
            st.caption("Map source columns to normalized event fields. Timestamp is required.")
            for field in _FIELDS:
                options = ["Not mapped", *columns]
                saved_column = saved.fields.get(field) if saved else None
                index = options.index(saved_column) if saved_column in options else 0
                selected = st.selectbox(
                    f"{field.replace('_', ' ').title()} column",
                    options,
                    index=index,
                    key=f"soc-map-{field}",
                )
                if selected != "Not mapped":
                    mapping[field] = selected
            if st.button(
                "Save mapping for this project",
                key="soc-save-mapping",
                disabled=not mapping.get("ts"),
            ):
                try:
                    service.save_field_mapping(project_id, log_format, mapping)
                    st.success("Log field mapping saved for this project and format.")
                except ValueError as exc:
                    st.error(f"Mapping was not saved: {validation_message(exc)}")

        project = project_repo.get(project_id)
        timezone_name = project.timezone if project is not None else "UTC"
        auth_year = None
        if log_format == "auth_log":
            auth_year = st.number_input(
                "Syslog year (choose the year for the first timestamp)",
                min_value=1970,
                max_value=9998,
                value=datetime.now().year,
                step=1,
                key="soc-auth-year",
            )
            st.caption(
                "Syslog timestamps omit year and timezone; both are assumed using the "
                "chosen year and project timezone."
            )
        current_fingerprint = (
            project_id,
            asset_id,
            format_label,
            uploaded.name if uploaded else "",
            content_hash(raw) if raw is not None else "",
            tuple(sorted(mapping.items())),
            auth_year,
            source_type,
        )
        if st.button(
            "Parse log file",
            type="primary",
            disabled=raw is None
            or (log_format not in {"auth_log", "clf"} and not mapping.get("ts")),
            key="soc-parse",
        ):
            if log_format == "clf":
                parsed = service.parse_clf(
                    raw or b"",
                    uploaded.name if uploaded else "access.log",
                    project_id=project_id,
                    asset_id=asset_id,
                    timezone_name=timezone_name,
                )
            elif log_format == "auth_log":
                parsed = service.parse_auth(
                    raw or b"",
                    uploaded.name if uploaded else "auth.log",
                    project_id=project_id,
                    asset_id=asset_id,
                    year=int(auth_year or datetime.now().year),
                    timezone_name=timezone_name,
                )
            else:
                parsed = service.parse_tabular(
                    raw or b"",
                    uploaded.name if uploaded else "logs",
                    project_id=project_id,
                    asset_id=asset_id,
                    format=log_format,
                    mapping=mapping,
                    timezone_name=timezone_name,
                    source_type=source_type,
                )
            set_session_value(
                _PENDING_KEY,
                {"fingerprint": current_fingerprint, "result": parsed},
            )

        pending = session_value(_PENDING_KEY)
        preview: EventImportResult | None = None
        if isinstance(pending, dict) and pending.get("fingerprint") == current_fingerprint:
            if isinstance(pending.get("result"), EventImportResult):
                preview = pending["result"]
        if preview is not None:
            estimate = service.estimate_import(project_id, asset_id, preview)
            st.subheader("Parse summary")
            kpi_strip(
                [
                    (label.replace("_", " ").title(), f"{count:,}")
                    for label, count in preview.counts.items()
                ]
            )
            st.caption(
                f"Status: {preview.status}. Parsed events remain in preview until confirmation."
            )
            st.caption(
                f"Duplicates skipped: {estimate.duplicates_skipped:,}. "
                f"Per-import memory estimate: {_format_bytes(estimate.import_memory_bytes)}. "
                f"Projected project total: {estimate.projected_total:,} events; "
                f"estimated event memory: {_format_bytes(estimate.total_memory_bytes)}."
            )
            if estimate.exceeds_project_cap:
                st.error(
                    f"Project event limit ({PROJECT_EVENT_CAP:,}) would be exceeded: "
                    f"{estimate.project_events:,} stored + {estimate.new_events:,} new unique "
                    f"events = {estimate.projected_total:,}. No events will be imported."
                )
            for error in preview.errors:
                st.error(validation_message(error))
            report = preview.invalid_report
            if report is not None and report.skipped:
                st.subheader("Invalid-row report")
                st.caption(
                    f"{report.total_lines:,} source lines; {report.parsed:,} parsed; "
                    f"{report.skipped:,} skipped. Examples are limited to the first 50."
                )
                st.json(report.reasons)
                examples = pd.DataFrame(
                    [example.model_dump() for example in report.examples],
                    columns=["line_number", "reason", "example"],
                )
                data_table(
                    examples,
                    alt="First 50 skipped log lines with sanitized reason and example",
                    id_column=None,
                    key="soc-invalid-rows",
                )
                st.download_button(
                    "Download invalid line numbers and reasons",
                    data=invalid_report_csv(report),
                    file_name="invalid_rows.csv",
                    mime="text/csv",
                    key="soc-invalid-report-download",
                )
            if preview.events:
                frame = pd.DataFrame(
                    [
                        {
                            "id": event.id,
                            "timestamp (UTC)": event.ts.strftime("%Y-%m-%d %H:%M:%S UTC"),
                            "source IP": str(event.src_ip or ""),
                            "user": event.user or "",
                            "method": event.method or "",
                            "URI": event.uri or "",
                            "status": event.status,
                            "outcome": event.outcome or "",
                        }
                        for event in preview.events[:100]
                    ]
                )
                data_table(
                    frame,
                    alt="First 100 normalized security events from the log preview",
                    id_column="id",
                    key="soc-preview",
                )
                if len(preview.events) > 100:
                    st.caption(
                        "Preview shows the first 100; confirmation imports all valid events."
                    )
            elif preview.status != "rejected":
                empty_state("No valid events were extracted. Review the invalid-row report above.")

            if preview.status == "rejected":
                st.error(
                    "This log cannot be imported. Correct the file or mapping, then parse again."
                )
            else:
                confirmed = st.checkbox(
                    "Confirm this log source belongs to the selected asset.",
                    key="soc-confirm-asset",
                )
                if st.button(
                    "Confirm and import events",
                    disabled=not confirmed or estimate.exceeds_project_cap,
                    key="soc-confirm-import",
                ):
                    try:
                        committed = service.commit_import(project_id, asset_id, preview)
                        set_session_value(_PENDING_KEY, None)
                        set_session_value(
                            "soc.import.notice",
                            f"Imported {committed.imported:,} events; "
                            f"{committed.duplicates_skipped:,} duplicates skipped.",
                        )
                        st.rerun()
                    except EventLimitError as exc:
                        st.error(validation_message(exc))
                    except ValueError as exc:
                        st.error(f"Events were not imported: {validation_message(exc)}")
