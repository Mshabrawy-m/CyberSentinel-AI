"""Filter findings, inspect evidence, and record audited lifecycle changes."""

import pandas as pd
import streamlit as st

from core.models import Asset, AuditLog, Evidence, Finding, FindingKind, FindingStatus, Severity
from core.repositories.session import session_repository
from modules.vulnerability.priority import breakdown_text
from modules.vulnerability.service import PrioritizedFinding, VulnerabilityService
from ui.components import (
    data_table,
    empty_state,
    evidence_ref,
    kpi_strip,
    page_header,
    severity_chip,
)
from ui.validation import validation_message

_KIND_LABELS = {
    "All": "All reported kinds",
    FindingKind.VULNERABILITY.value: "Vulnerabilities",
    FindingKind.EXPOSURE.value: "Exposures",
    FindingKind.OBSERVATION.value: "Observations",
}


def _row(row: PrioritizedFinding) -> dict[str, object]:
    finding = row.finding
    return {
        "id": finding.id,
        "title": finding.title,
        "kind": finding.kind.value,
        "severity": finding.severity.value,
        "status": finding.status.value,
        "asset": row.asset_name,
        "source": finding.source,
        "priority": row.priority.result,
    }


page_header(
    "Vulnerabilities",
    "Review evidence-backed vulnerabilities and exposures by priority; "
    "informational observations are listed separately.",
    key="vulnerabilities",
)
finding_repo = session_repository(Finding)
asset_repo = session_repository(Asset)
evidence_repo = session_repository(Evidence)
audit_repo = session_repository(AuditLog)
service = VulnerabilityService(finding_repo, asset_repo, evidence_repo, audit_repo)

summary = service.summary()
kpi_strip(
    [
        ("Findings", f"{summary['findings']:,}"),
        ("Vulnerabilities", f"{summary['vulnerabilities']:,}"),
        ("Exposures", f"{summary['exposures']:,}"),
        ("Observations", f"{summary['observations']:,}"),
        ("Open", f"{summary['open']:,}"),
    ]
)

if not finding_repo.list():
    empty_state(
        "No findings are available. Import an assessment report or load the "
        "synthetic demo dataset from Projects."
    )
else:
    assets = asset_repo.list()
    asset_names = {asset.id: asset.name for asset in assets}
    filters = st.columns(3)
    with filters[0]:
        severity_filter = st.selectbox(
            "Severity",
            ["All", *[severity.value for severity in Severity]],
            key="vuln-severity-filter",
        )
    with filters[1]:
        status_filter = st.selectbox(
            "Status", ["All", *[status.value for status in FindingStatus]], key="vuln-status-filter"
        )
    with filters[2]:
        asset_filter = st.selectbox(
            "Asset",
            ["All", *list(asset_names)],
            format_func=lambda value: "All assets" if value == "All" else asset_names[value],
            key="vuln-asset-filter",
        )
    second_filter_row = st.columns(2)
    with second_filter_row[0]:
        kind_filter = st.selectbox(
            "Kind",
            ["All", *[kind.value for kind in FindingKind]],
            format_func=lambda value: _KIND_LABELS[value],
            key="vuln-kind-filter",
        )
    with second_filter_row[1]:
        source_filter = st.selectbox(
            "Source",
            ["All", *sorted({finding.source for finding in finding_repo.list()})],
            key="vuln-source-filter",
        )

    rows = [
        row
        for row in service.list_prioritized(
            severity=severity_filter,
            status=status_filter,
            asset_id=asset_filter,
            kind=kind_filter,
            source=source_filter,
        )
        if row.finding.kind != FindingKind.OBSERVATION
    ]
    observations = (
        service.list_prioritized(
            severity=severity_filter,
            status=status_filter,
            asset_id=asset_filter,
            kind=FindingKind.OBSERVATION.value,
            source=source_filter,
        )
        if kind_filter in {"All", FindingKind.OBSERVATION.value}
        else []
    )
    if not rows and kind_filter != FindingKind.OBSERVATION.value:
        empty_state("No findings match these filters. Clear a filter to restore the result list.")
    if rows:
        frame = pd.DataFrame([_row(row) for row in rows])
        data_table(
            frame,
            alt="Evidence-backed findings sorted from highest to lowest priority",
            column_config={
                "priority": st.column_config.NumberColumn("Priority", format="%.1f"),
            },
            id_column="id",
            key="vulnerability-list",
        )

    if observations:
        st.subheader("Observations")
        st.caption(
            "Informational findings — not vulnerabilities or exposures; "
            "excluded from priority scoring."
        )
        data_table(
            pd.DataFrame(
                [
                    {
                        "id": row.finding.id,
                        "title": row.finding.title,
                        "severity": row.finding.severity.value,
                        "status": row.finding.status.value,
                        "asset": row.asset_name,
                        "source": row.finding.source,
                    }
                    for row in observations
                ]
            ),
            alt="Informational observations with cited evidence",
            id_column="id",
            key="observation-list",
        )

    detail_rows = [*rows, *observations]
    if not detail_rows:
        st.stop()

    selected_id = st.selectbox(
        "Finding details",
        options=[row.finding.id for row in detail_rows],
        format_func=lambda finding_id: next(
            f"{row.finding.title} ({finding_id})"
            for row in detail_rows
            if row.finding.id == finding_id
        ),
        key="vuln-selected-finding",
    )
    finding, evidence, asset, priority = service.detail(selected_id)
    st.text(finding.title)
    severity_chip(finding.severity)
    if finding.kind == FindingKind.EXPOSURE:
        st.caption("Exposure — not a vulnerability")
    elif finding.kind == FindingKind.OBSERVATION:
        st.caption("Observation — informational, not a vulnerability")
    else:
        st.caption("Vulnerability finding")
    st.text(finding.description or "No description was supplied by the source report.")
    st.text(f"Asset: {asset.name} · Source: {finding.source} · Status: {finding.status.value}")
    if finding.cve_list:
        st.markdown("**CVEs**")
        st.text(", ".join(finding.cve_list))
    if finding.kind != FindingKind.OBSERVATION:
        st.markdown("**Priority breakdown**")
        st.code(breakdown_text(priority), language=None)
    st.markdown("**Evidence**")
    if not evidence:
        empty_state("No cited evidence is available for this finding.")
    else:
        for item in evidence:
            evidence_ref(item.id, key=f"vuln-{finding.id.lower()}-{item.id.lower()}")
            st.text(f"{item.source_file} · {item.locator}")
            st.text(item.excerpt or "No excerpt stored.")
    if finding.related_finding_ids:
        st.markdown("**Cross-source links**")
        st.text(" · ".join(finding.related_finding_ids))

    allowed_statuses = service.allowed_statuses(finding)
    if allowed_statuses:
        with st.form(f"vulnerability-status-{finding.id}"):
            st.subheader("Change status")
            new_status = st.selectbox(
                "New status",
                allowed_statuses,
                format_func=lambda value: value.value.replace("_", " ").title(),
                key=f"vuln-new-status-{finding.id}",
            )
            actor = st.text_input(
                "Analyst *", value="workspace user", key=f"vuln-actor-{finding.id}"
            )
            note = st.text_area("Audit note *", key=f"vuln-note-{finding.id}")
            reason = st.text_input(
                "Reason * for accepted risk or false positive",
                key=f"vuln-reason-{finding.id}",
            )
            submitted = st.form_submit_button("Save status change", type="primary")
        if submitted:
            try:
                service.transition(
                    finding.id,
                    new_status,
                    actor=actor,
                    note=note,
                    reason=reason,
                )
                st.success("Finding status updated and audit entry recorded.")
                st.rerun()
            except ValueError as exc:
                st.error(f"Status was not changed: {validation_message(exc)}")
