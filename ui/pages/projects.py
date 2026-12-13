"""Create and manage project assessment boundaries."""

import pandas as pd
import streamlit as st
from pydantic import ValidationError

from core.models import Asset, AuditLog, Project
from core.repositories.session import session_repository
from modules.projects.service import ProjectService
from ui.components import data_table, empty_state, page_header

page_header(
    "Projects",
    "Manage projects that group authorized assets and evidence.",
    key="projects",
)
project_repo = session_repository(Project)
service = ProjectService(
    project_repo,
    session_repository(Asset),
    session_repository(AuditLog),
)

with st.form("project-create"):
    st.subheader("Create project")
    name = st.text_input("Project name", max_chars=120)
    description = st.text_area("Description", max_chars=1000)
    timezone = st.text_input("Timezone", value="UTC", help="Use an IANA timezone, such as UTC.")
    analysis_window_days = st.number_input(
        "Default analysis window (days)", min_value=1, max_value=365, value=7, step=1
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
        st.rerun()
    except (ValidationError, ValueError) as exc:
        st.error(f"Project was not created: {exc}")

projects = service.list_projects()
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
            edit_name = st.text_input("Project name", value=selected.name, key="project-edit-name")
            edit_description = st.text_area(
                "Description", value=selected.description, key="project-edit-description"
            )
            edit_timezone = st.text_input(
                "Timezone", value=selected.timezone, key="project-edit-timezone"
            )
            edit_window = st.number_input(
                "Default analysis window (days)",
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
                st.error(f"Project was not updated: {exc}")
        st.subheader("Delete project")
        st.caption("Deleting a project also deletes its registered assets.")
        confirmed = st.checkbox(
            f"Confirm deletion of {selected.name}", key=f"project-delete-confirm-{selected.id}"
        )
        if st.button("Delete project", key=f"project-delete-{selected.id}", disabled=not confirmed):
            service.delete_project(selected.id)
            st.rerun()
