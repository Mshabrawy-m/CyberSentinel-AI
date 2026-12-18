"""Assemble exact, project-scoped readiness and evidence counts."""

from dataclasses import dataclass

import pandas as pd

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
from core.repositories.protocol import Repository
from modules.correlation.coverage import analyze_coverage
from modules.detection.loader import load_rules


@dataclass(frozen=True)
class ReadinessItem:
    name: str
    status: str
    detail: str


@dataclass(frozen=True)
class OverviewSnapshot:
    project: Project
    assets: tuple[Asset, ...]
    findings: tuple[Finding, ...]
    event_count: int
    alerts: tuple[Alert, ...]
    incidents: tuple[Incident, ...]
    correlations: tuple[Correlation, ...]
    recent_audit: tuple[AuditLog, ...]
    readiness: tuple[ReadinessItem, ...]
    blind_spots: tuple[str, ...]


def build_overview(
    project_id: str,
    *,
    projects: Repository[Project],
    assets: Repository[Asset],
    findings: Repository[Finding],
    events: Repository[SecurityEvent],
    alerts: Repository[Alert],
    incidents: Repository[Incident],
    correlations: Repository[Correlation],
    audit: Repository[AuditLog],
    import_history: Repository[ImportHistory],
) -> OverviewSnapshot | None:
    """Build project-only counts, readiness, recent audit, and source blind spots."""
    project = projects.get(project_id)
    if project is None:
        return None

    project_assets = tuple(item for item in assets.list() if item.project_id == project_id)
    asset_ids = {item.id for item in project_assets}
    project_findings = tuple(
        item for item in findings.list() if item.asset_id in asset_ids
    )
    columnar = getattr(events, "columnar", None)
    if columnar is None:
        raise TypeError("Overview event counts require a columnar-capable repository.")
    event_columns = columnar(("id", "project_id", "asset_id", "source_type"))
    project_event_indices = [
        index for index, value in enumerate(event_columns["project_id"])
        if value == project_id
    ]
    event_ids = {str(event_columns["id"][index]) for index in project_event_indices}
    project_event_rows = [
        {
            "asset_id": event_columns["asset_id"][index],
            "source_type": (
                event_columns["source_type"][index].value
                if event_columns["source_type"][index] is not None
                else None
            ),
        }
        for index in project_event_indices
    ]
    project_alerts = tuple(
        item for item in alerts.list()
        if item.asset_id in asset_ids or bool(set(item.event_ids) & event_ids)
    )
    alert_ids = {item.id for item in project_alerts}
    finding_ids = {item.id for item in project_findings}
    project_incidents = tuple(
        item for item in incidents.list()
        if item.asset_id in asset_ids
        or bool(set(item.alert_ids) & alert_ids)
        or bool(set(item.finding_ids) & finding_ids)
    )
    incident_ids = {item.id for item in project_incidents}
    project_correlations = tuple(
        item for item in correlations.list() if item.finding_id in finding_ids
    )
    related_ids = (
        {project_id}
        | asset_ids
        | event_ids
        | finding_ids
        | alert_ids
        | incident_ids
        | {item.id for item in project_correlations}
    )
    recent_audit = tuple(
        sorted(
            (item for item in audit.list() if item.entity_id in related_ids),
            key=lambda item: (item.timestamp, item.id),
            reverse=True,
        )[:10]
    )

    imported_report_types = sorted(
        {
            item.file_type
            for item in import_history.list()
            if item.project_id == project_id and item.record_count > 0
        }
    )
    log_source_types = sorted(
        {
            str(row["source_type"])
            for row in project_event_rows
            if row["source_type"] is not None
        }
    )
    rules = load_rules("data/rules")
    readiness = (
        ReadinessItem(
            "Assets",
            "Ready" if project_assets else "Missing",
            f"{len(project_assets):,} asset(s) in this project",
        ),
        ReadinessItem(
            "Pentest reports",
            "Imported" if imported_report_types else "Missing",
            (
                ", ".join(imported_report_types)
                if imported_report_types
                else "No successful report import"
            ),
        ),
        ReadinessItem(
            "SOC logs",
            "Imported" if project_event_indices else "Missing",
            ", ".join(log_source_types) if log_source_types else "No normalized events",
        ),
        ReadinessItem(
            "Detection rules",
            "Ready" if rules else "Missing",
            f"{len(rules):,} validated rule(s) available",
        ),
        ReadinessItem(
            "Detection run",
            "Alerts recorded" if project_alerts else "Not run",
            f"{len(project_alerts):,} alert(s)",
        ),
        ReadinessItem(
            "Incident review",
            "Started" if project_incidents else "Not started",
            f"{len(project_incidents):,} incident(s)",
        ),
    )
    coverage = analyze_coverage(
        project_findings,
        pd.DataFrame(project_event_rows, columns=("asset_id", "source_type")),
    )
    blind_spots = tuple(sorted({spot for row in coverage for spot in row.blind_spots}))
    return OverviewSnapshot(
        project=project,
        assets=project_assets,
        findings=project_findings,
        event_count=len(project_event_indices),
        alerts=project_alerts,
        incidents=project_incidents,
        correlations=project_correlations,
        recent_audit=recent_audit,
        readiness=readiness,
        blind_spots=blind_spots,
    )
