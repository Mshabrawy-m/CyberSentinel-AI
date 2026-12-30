"""Create and manage project assessment boundaries."""

import pandas as pd
import streamlit as st
from pydantic import ValidationError

from core.bundle import BundleError, BundleRepositories, ProjectBundleService
from core.models import (
    AgentRun,
    Alert,
    Asset,
    AuditLog,
    Correlation,
    Evidence,
    Finding,
    ImportFieldMapping,
    ImportHistory,
    ImportStatus,
    Incident,
    LogFieldMapping,
    Project,
    SecurityEvent,
)
from core.repositories.session import session_repository
from modules.assets.service import AssetService
from modules.demo.service import DemoDatasetService
from modules.import_history.service import ImportHistoryService
from modules.pentest.service import PentestImportService
from modules.projects.service import ProjectService
from modules.soc.event_store import EventStore
from modules.soc.service import SocLogService
from ui.components import data_table, empty_state, page_header
from ui.validation import validation_message

page_header(
    "Projects",
    "Manage projects that group authorized assets and evidence.",
    key="projects",
)
flash = st.session_state.pop("projects.flash", None)
if flash:
    st.success(flash)
project_repo = session_repository(Project)
asset_repo = session_repository(Asset)
audit_repo = session_repository(AuditLog)
service = ProjectService(
    project_repo,
    asset_repo,
    audit_repo,
)
bundle_service = ProjectBundleService(
    BundleRepositories(
        projects=project_repo,
        assets=session_repository(Asset),
        findings=session_repository(Finding),
        alerts=session_repository(Alert),
        incidents=session_repository(Incident),
        correlations=session_repository(Correlation),
        agent_runs=session_repository(AgentRun),
        audit=session_repository(AuditLog),
        events=session_repository(SecurityEvent),
    )
)
history_repo = session_repository(ImportHistory)
history_service = ImportHistoryService(history_repo)
pentest_import_service = PentestImportService(
    projects=project_repo,
    assets=asset_repo,
    findings=session_repository(Finding),
    evidence=session_repository(Evidence),
    audit=audit_repo,
    import_history=history_service,
    field_mappings=session_repository(ImportFieldMapping),
)
demo_service = DemoDatasetService(
    service,
    AssetService(project_repo, asset_repo, audit_repo),
    pentest_import_service,
    SocLogService(
        projects=project_repo,
        assets=asset_repo,
        field_mappings=session_repository(LogFieldMapping),
        event_store=EventStore(session_repository(SecurityEvent)),
        audit_logs=audit_repo,
    ),
)

with st.form("project-create"):
    st.subheader("Create project")
    name = st.text_input("Project name *", max_chars=120)
    description = st.text_area("Description", max_chars=1000)
    timezone = st.text_input("Timezone *", value="UTC", help="Use an IANA timezone, such as UTC.")
    analysis_window_days = st.number_input(
        "Default analysis window (days) *", min_value=1, max_value=365, value=7, step=1
    )
    create_submitted = st.form_submit_button("Create project", type="primary")
if create_submitted:
    try:
        service.create_project(
            name=name,
            description=description,
            timezone=timezone,
            analysis_window_days=analysis_window_days,
        )
        st.session_state["projects.flash"] = (
            "Project created. Next: add an asset under Assess > Assets."
        )
        st.rerun()
    except (ValidationError, ValueError) as exc:
        st.error(f"Project was not created: {validation_message(exc)}")

if st.button("Load demo dataset", key="projects-load-demo"):
    try:
        loaded = demo_service.load()
        st.success(
            f"Loaded clearly labeled synthetic demo data into {loaded.project.name} "
            f"({loaded.finding_count} scanner findings, {loaded.event_count:,} log events)."
        )
    except (ValidationError, ValueError) as exc:
        st.error(f"Demo dataset was not loaded: {validation_message(exc)}")

projects = service.list_projects()
st.subheader("Project bundle")
project_ids = [project.id for project in projects]
selected_export_id = st.selectbox(
    "Project to export",
    options=project_ids,
    index=0 if project_ids else None,
    format_func=lambda project_id: next(
        project.name for project in projects if project.id == project_id
    ),
    placeholder="Create a project to enable export",
    key="bundle-export-project",
)
include_events = st.checkbox("Include imported events", value=False, key="bundle-include-events")
export_data = (
    bundle_service.export_bundle(selected_export_id, include_events=include_events)
    if selected_export_id
    else b""
)
st.download_button(
    "Export project bundle",
    data=export_data,
    file_name=(
        f"project_{selected_export_id}.csbundle.json"
        if selected_export_id
        else "project.csbundle.json"
    ),
    mime="application/json",
    disabled=selected_export_id is None,
    key="bundle-download",
)
uploaded_bundle = st.file_uploader(
    "Import project bundle",
    type=["json"],
    help="Import a validated .csbundle.json file into this session.",
    key="bundle-upload",
)
history_project_id = st.selectbox(
    "Project for import history",
    options=project_ids,
    index=0 if project_ids else None,
    format_func=lambda project_id: next(
        project.name for project in projects if project.id == project_id
    ),
    placeholder="Create or import a project first",
    key="bundle-history-project",
)
if st.button("Import bundle", disabled=uploaded_bundle is None, key="bundle-import"):
    try:
        raw_bundle = uploaded_bundle.getvalue()
        imported = bundle_service.import_bundle(raw_bundle, source_name=uploaded_bundle.name)
        history_service.record_import(
            project_id=imported.project.id,
            file_name=uploaded_bundle.name,
            file_type=uploaded_bundle.type or "application/json",
            content=raw_bundle,
            record_count=imported.record_count,
            status=ImportStatus.OK,
        )
        st.success("Project bundle imported and audited.")
        st.rerun()
    except BundleError as exc:
        st.error(f"Bundle was not imported: {validation_message(exc)}")
        if history_project_id:
            history_service.record_import(
                project_id=history_project_id,
                file_name=uploaded_bundle.name,
                file_type=uploaded_bundle.type or "application/json",
                content=uploaded_bundle.getvalue(),
                record_count=0,
                status=ImportStatus.REJECTED,
                error_summary=str(exc),
            )

if not projects:
    empty_state("No project exists. Create a project to define the assessment boundary.")
else:
    frame = pd.DataFrame(
        [
            {
                "id": project.id,
                "name": project.name,
                "description": project.description,
                "timezone": project.timezone,
                "analysis window (days)": project.analysis_window_days,
            }
            for project in projects
        ]
    )
    data_table(
        frame,
        alt="Projects and their analysis defaults",
        id_column="id",
        key="project-table",
    )
    labels = {project.id: project.name for project in projects}
    selected_id = st.selectbox(
        "Project to edit or delete",
        options=list(labels),
        format_func=lambda project_id: labels[project_id],
        key="project-selected",
    )
    selected = project_repo.get(selected_id)
    if selected is not None:
        with st.form(f"project-edit-{selected.id}"):
            st.subheader("Edit project")
            edit_name = st.text_input(
                "Project name *", value=selected.name, key="project-edit-name"
            )
            edit_description = st.text_area(
                "Description", value=selected.description, key="project-edit-description"
            )
            edit_timezone = st.text_input(
                "Timezone *", value=selected.timezone, key="project-edit-timezone"
            )
            edit_window = st.number_input(
                "Default analysis window (days) *",
                min_value=1,
                max_value=365,
                value=selected.analysis_window_days,
                step=1,
                key="project-edit-window",
            )
            edit_submitted = st.form_submit_button("Save changes")
        if edit_submitted:
            try:
                service.update_project(
                    selected.id,
                    name=edit_name,
                    description=edit_description,
                    timezone=edit_timezone,
                    analysis_window_days=edit_window,
                )
                st.rerun()
            except (ValidationError, ValueError) as exc:
                st.error(f"Project was not updated: {validation_message(exc)}")
        st.subheader("Delete project")
        st.caption("Deleting a project also deletes its registered assets.")
        confirmed = st.checkbox(
            f"Confirm deletion of {selected.name}", key=f"project-delete-confirm-{selected.id}"
        )
        if st.button("Delete project", key=f"project-delete-{selected.id}", disabled=not confirmed):
            service.delete_project(selected.id)
            st.rerun()

st.subheader("Import history")
if history_project_id is None:
    empty_state("No project import history exists. Create or import a project to record its files.")
else:
    history = history_service.list_for_project(history_project_id)
    if not history:
        empty_state(
            "No imports are recorded for this project. Import a project bundle to start history."
        )
    else:
        history_frame = pd.DataFrame(
            [
                {
                    "id": entry.id,
                    "file name": entry.file_name,
                    "type": entry.file_type,
                    "size (bytes)": entry.size_bytes,
                    "sha256": entry.sha256,
                    "timestamp (UTC)": entry.timestamp.strftime("%Y-%m-%d %H:%M UTC"),
                    "records": entry.record_count,
                    "status": entry.status.value,
                    "error summary": entry.error_summary,
                }
                for entry in history
            ]
        )
        data_table(
            history_frame,
            alt="File import attempts recorded for the selected project",
            id_column="id",
            key="project-import-history",
        )
