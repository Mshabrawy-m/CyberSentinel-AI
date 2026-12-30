"""Register and manage project-owned assets."""

import pandas as pd
import streamlit as st
from pydantic import ValidationError

from core.models import Asset, AuditLog, Criticality, Project, SecurityEvent
from core.repositories.session import session_repository
from modules.assets.service import AssetService
from modules.soc.event_store import EventStore
from ui.components import data_table, empty_state, page_header
from ui.validation import validation_message

_ASSET_TYPES = ["web application", "server", "network device", "database", "other"]
_ASSET_TYPE_OPTIONS = ["", *_ASSET_TYPES]


def _type_label(value: str) -> str:
    return "Select asset type" if value == "" else value


def _type_options(current: str | None = None) -> list[str]:
    options = list(_ASSET_TYPES)
    if current and current not in options:
        options = [current, *options]
    return options


page_header(
    "Assets",
    "Track systems authorized for assessment and their criticality.",
    key="assets",
)
project_repo = session_repository(Project)
asset_repo = session_repository(Asset)
service = AssetService(project_repo, asset_repo, session_repository(AuditLog))
flash = st.session_state.pop("assets.flash", None)
if flash:
    st.success(flash)
projects = project_repo.list()

if not projects:
    empty_state("No project exists. Create a project before registering an asset.")
else:
    project_names = {project.id: project.name for project in projects}
    selected_project_id = st.selectbox(
        "Project *",
        options=list(project_names),
        format_func=lambda project_id: project_names[project_id],
        key="asset-project",
    )
    with st.form("asset-create"):
        st.subheader("Add asset")
        name = st.text_input("Asset name *", max_chars=120)
        asset_type = st.selectbox(
            "Asset type *", options=_ASSET_TYPE_OPTIONS, format_func=_type_label, key="asset-type"
        )
        ips_text = st.text_area("IP addresses", help="One IPv4 or IPv6 address per line.")
        hostnames_text = st.text_area("Hostnames", help="One hostname per line.")
        base_url = st.text_input("Base URL", help="Optional; must start with http:// or https://.")
        criticality = st.selectbox(
            "Criticality *",
            options=list(Criticality),
            format_func=lambda value: value.value.title(),
        )
        in_scope = st.checkbox("Authorized for assessment", value=False)
        authorization_note = st.text_input(
            "Authorization note", help="Required when this asset is in scope."
        )
        tester_ips_text = st.text_area("Tester IPs", help="One IPv4 or IPv6 address per line.")
        submitted = st.form_submit_button("Add asset", type="primary")
    if submitted:
        try:
            service.create_asset(
                project_id=selected_project_id,
                name=name,
                type=asset_type,
                ips=[value.strip() for value in ips_text.splitlines() if value.strip()],
                hostnames=[value.strip() for value in hostnames_text.splitlines() if value.strip()],
                base_url=base_url.strip() or None,
                criticality=criticality.value,
                in_scope=in_scope,
                authorization_note=authorization_note.strip() or None,
                tester_ips=[
                    value.strip() for value in tester_ips_text.splitlines() if value.strip()
                ],
            )
            st.session_state["assets.flash"] = (
                "Asset added. Next: import a report under Assess > Pentest Import."
            )
            st.rerun()
        except (ValidationError, ValueError) as exc:
            st.error(f"Asset was not added: {validation_message(exc)}")

    assets = service.list_assets(selected_project_id)
    if not assets:
        empty_state("No asset is registered in this project. Add the first authorized asset above.")
    else:
        frame = pd.DataFrame(
            [
                {
                    "id": asset.id,
                    "name": asset.name,
                    "type": asset.type,
                    "IPs": ", ".join(str(value) for value in asset.ips),
                    "hostnames": ", ".join(asset.hostnames),
                    "base URL": str(asset.base_url) if asset.base_url else "",
                    "criticality": asset.criticality.value.title(),
                    "in scope": asset.in_scope,
                }
                for asset in assets
            ]
        )
        data_table(
            frame,
            alt="Assets registered to the selected project",
            id_column="id",
            key="asset-table",
        )
        asset_names = {asset.id: asset.name for asset in assets}
        selected_asset_id = st.selectbox(
            "Asset to edit or delete",
            options=list(asset_names),
            format_func=lambda asset_id: asset_names[asset_id],
            key="asset-selected",
        )
        selected_asset = asset_repo.get(selected_asset_id)
        if selected_asset is not None:
            type_options = _type_options(selected_asset.type)
            with st.form(f"asset-edit-{selected_asset.id}"):
                st.subheader("Edit asset")
                edit_name = st.text_input(
                    "Asset name *", value=selected_asset.name, key="asset-edit-name"
                )
                edit_type = st.selectbox(
                    "Asset type *",
                    options=type_options,
                    index=type_options.index(selected_asset.type),
                    key="asset-edit-type",
                )
                edit_ips = st.text_area(
                    "IP addresses",
                    value="\n".join(str(value) for value in selected_asset.ips),
                    key="asset-edit-ips",
                )
                edit_hosts = st.text_area(
                    "Hostnames",
                    value="\n".join(selected_asset.hostnames),
                    key="asset-edit-hosts",
                )
                edit_url = st.text_input(
                    "Base URL",
                    value=str(selected_asset.base_url) if selected_asset.base_url else "",
                    key="asset-edit-url",
                )
                edit_criticality = st.selectbox(
                    "Criticality *",
                    options=list(Criticality),
                    index=list(Criticality).index(selected_asset.criticality),
                    format_func=lambda value: value.value.title(),
                    key="asset-edit-criticality",
                )
                edit_scope = st.checkbox(
                    "Authorized for assessment",
                    value=selected_asset.in_scope,
                    key="asset-edit-scope",
                )
                edit_note = st.text_input(
                    "Authorization note",
                    value=selected_asset.authorization_note or "",
                    key="asset-edit-note",
                )
                edit_testers = st.text_area(
                    "Tester IPs",
                    value="\n".join(str(value) for value in selected_asset.tester_ips),
                    key="asset-edit-testers",
                )
                edit_submitted = st.form_submit_button("Save asset changes")
            if edit_submitted:
                try:
                    service.update_asset(
                        selected_asset.id,
                        name=edit_name,
                        type=edit_type,
                        ips=[value.strip() for value in edit_ips.splitlines() if value.strip()],
                        hostnames=[
                            value.strip() for value in edit_hosts.splitlines() if value.strip()
                        ],
                        base_url=edit_url.strip() or None,
                        criticality=edit_criticality,
                        in_scope=edit_scope,
                        authorization_note=edit_note.strip() or None,
                        tester_ips=[
                            value.strip() for value in edit_testers.splitlines() if value.strip()
                        ],
                    )
                    EventStore(session_repository(SecurityEvent)).retag_asset(
                        selected_asset.project_id,
                        selected_asset.id,
                        {value.strip() for value in edit_testers.splitlines() if value.strip()},
                    )
                    st.rerun()
                except (ValidationError, ValueError) as exc:
                    st.error(f"Asset was not updated: {validation_message(exc)}")
            st.subheader("Delete asset")
            confirmed = st.checkbox(
                f"Confirm deletion of {selected_asset.name}",
                key=f"asset-delete-confirm-{selected_asset.id}",
            )
            if st.button(
                "Delete asset",
                key=f"asset-delete-{selected_asset.id}",
                disabled=not confirmed,
            ):
                service.delete_asset(selected_asset.id)
                st.rerun()
