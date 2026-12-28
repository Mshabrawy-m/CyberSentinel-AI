"""Typed, deterministic report data assembled only from supplied project records."""

from __future__ import annotations

import hashlib
import json
from collections.abc import Collection, Iterable
from datetime import UTC, date
from typing import Generic, Literal, TypeVar

from pydantic import BaseModel, ConfigDict, Field, model_validator

from core.models import (
    AgentRun,
    Alert,
    Asset,
    Correlation,
    CorrelationState,
    Evidence,
    Finding,
    FindingKind,
    Incident,
    Project,
    Severity,
)
from modules.alerts import group_alerts
from modules.correlation.coverage import FindingCoverage
from modules.mitre.service import CoverageMatrix
from modules.reports.ai_sections import report_ai_sections
from modules.vulnerability.priority import calculate_priority

MAX_ROWS_PER_TABLE = 200
REPORT_SECTIONS = (
    "findings",
    "detections",
    "incidents",
    "red_to_blue",
    "mitre_coverage",
    "blind_spots",
    "recommendations",
    "evidence",
    "methodology",
    "ai_sections",
)

_RowT = TypeVar("_RowT")


class ReportModel(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class CappedRows(ReportModel, Generic[_RowT]):
    rows: tuple[_RowT, ...]
    total_rows: int = Field(ge=0)
    omitted_count: int = Field(ge=0)
    omitted_note: str | None = None

    @model_validator(mode="after")
    def row_counts_are_consistent(self) -> "CappedRows[_RowT]":
        if len(self.rows) > MAX_ROWS_PER_TABLE:
            raise ValueError(f"report tables are capped at {MAX_ROWS_PER_TABLE} rows")
        if len(self.rows) + self.omitted_count != self.total_rows:
            raise ValueError("table row counts do not match")
        expected = f"{self.omitted_count} more not shown" if self.omitted_count else None
        if self.omitted_note != expected:
            raise ValueError("omitted_note must explicitly report omitted rows")
        return self


class ReportCover(ReportModel):
    project: str
    utc_date: date
    authorization_scope_note: str
    tester_ips: CappedRows[str]


class ReportSummary(ReportModel):
    assets: int = Field(ge=0)
    findings: int = Field(ge=0)
    vulnerabilities: int = Field(ge=0)
    exposures: int = Field(ge=0)
    observations: int = Field(ge=0)
    alerts: int = Field(ge=0)
    detection_events: int = Field(ge=0)
    alert_groups: int = Field(ge=0)
    incidents: int = Field(ge=0)
    correlations: int = Field(ge=0)
    confirmed_correlations: int = Field(ge=0)
    evidence_items: int = Field(ge=0)
    reviewed_ai_sections: int = Field(ge=0)
    pending_ai_outputs_excluded: int = Field(ge=0)
    rejected_ai_outputs_excluded: int = Field(ge=0)


class ReportFinding(ReportModel):
    id: str
    kind: FindingKind
    title: str
    asset: str
    severity: Severity
    status: str
    priority_score: float
    priority_base: float
    priority_source: str
    priority_multiplier: float
    solution: str | None
    evidence_ids: tuple[str, ...]


class FindingsSection(ReportModel):
    vulnerabilities: CappedRows[ReportFinding]
    exposures: CappedRows[ReportFinding]
    observations: CappedRows[ReportFinding]


class ReportAlert(ReportModel):
    id: str
    rule_id: str
    severity: Severity
    event_count: int
    source_ip: str | None
    window_start_utc: str
    window_end_utc: str


class ReportAlertGroup(ReportModel):
    id: str
    source_ip: str
    asset_id: str
    alert_count: int
    rule_ids: tuple[str, ...]
    severity: Severity
    event_count: int
    window_start_utc: str
    window_end_utc: str


class DetectionsSection(ReportModel):
    alerts: CappedRows[ReportAlert]
    alert_groups: CappedRows[ReportAlertGroup]


class ReportIncident(ReportModel):
    id: str
    title: str
    severity: Severity
    status: str
    asset_id: str | None
    alert_count: int
    finding_count: int
    created_at_utc: str


class ReportCorrelation(ReportModel):
    id: str
    finding_id: str
    state: CorrelationState
    state_wording: str
    interpretation: str
    score: int
    analyst_approved: bool
    evidence_ids: tuple[str, ...]


class RedToBlueSection(ReportModel):
    rows: CappedRows[ReportCorrelation]


class ReportMitreCoverage(ReportModel):
    technique_id: str
    technique_name: str
    status: str
    rule_ids: tuple[str, ...]
    finding_ids: tuple[str, ...]
    alert_ids: tuple[str, ...]


class MitreCoverageSection(ReportModel):
    covered: int
    not_covered: int
    not_applicable: int
    note: Literal["Coverage reflects imported rules and sources only."]
    rows: CappedRows[ReportMitreCoverage]


class ReportRecommendation(ReportModel):
    finding_id: str
    finding_title: str
    solution: str


class ReportEvidence(ReportModel):
    evidence_id: str
    source_file: str
    sha256: str


class MethodologySection(ReportModel):
    methodology: str
    limitations: tuple[str, ...]


class ReviewedAIReportSection(ReportModel):
    run_id: str
    agent_type: str
    target_id: str
    reviewed_by: str
    reviewed_at_utc: str
    label: str
    output: dict[str, object]


class ReportDocument(ReportModel):
    schema_version: Literal[1] = 1
    report_id: str
    included_sections: tuple[str, ...]
    cover: ReportCover
    summary: ReportSummary
    findings: FindingsSection | None = None
    detections: DetectionsSection | None = None
    incidents: CappedRows[ReportIncident] | None = None
    red_to_blue: RedToBlueSection | None = None
    mitre_coverage: MitreCoverageSection | None = None
    blind_spots: CappedRows[str] | None = None
    recommendations: CappedRows[ReportRecommendation] | None = None
    evidence: CappedRows[ReportEvidence] | None = None
    methodology: MethodologySection | None = None
    ai_sections: CappedRows[ReviewedAIReportSection] | None = None


_CORRELATION_WORDING = {
    CorrelationState.NO_RELATED_EVIDENCE: (
        "No related evidence",
        "No related evidence was identified in the imported sources.",
    ),
    CorrelationState.POTENTIALLY_RELATED: (
        "Potentially related",
        "Related evidence is possible but has not been confirmed.",
    ),
    CorrelationState.CORROBORATED: (
        "Corroborated",
        "Evidence is supported by independent sources; confirmation is not established.",
    ),
    CorrelationState.CONFIRMED: (
        "Confirmed",
        "Direct-indicator evidence was confirmed and approved by an analyst.",
    ),
}


def build_report(
    *,
    project: Project,
    assets: Iterable[Asset],
    findings: Iterable[Finding],
    alerts: Iterable[Alert],
    incidents: Iterable[Incident],
    correlations: Iterable[Correlation],
    evidence: Iterable[Evidence],
    agent_runs: Iterable[AgentRun],
    mitre_coverage: CoverageMatrix,
    blind_spots: Iterable[FindingCoverage],
    included_sections: Collection[str] | None = None,
) -> ReportDocument:
    """Build a stable report snapshot; no clock, filesystem, or network is consulted."""
    selected_sections = tuple(sorted(
        set(REPORT_SECTIONS if included_sections is None else included_sections)
    ))
    unknown_sections = set(selected_sections) - set(REPORT_SECTIONS)
    if unknown_sections:
        raise ValueError(f"unknown report sections: {', '.join(sorted(unknown_sections))}")

    asset_rows = sorted(
        (asset for asset in assets if asset.project_id == project.id),
        key=lambda item: item.id,
    )
    assets_by_id = {asset.id: asset for asset in asset_rows}
    asset_ids = set(assets_by_id)
    finding_rows = sorted(
        (finding for finding in findings if finding.asset_id in asset_ids),
        key=lambda item: item.id,
    )
    finding_ids = {finding.id for finding in finding_rows}
    alert_rows = sorted(
        (alert for alert in alerts if alert.asset_id in asset_ids),
        key=lambda item: item.id,
    )
    alert_ids = {alert.id for alert in alert_rows}
    incident_rows = sorted(
        (
            incident
            for incident in incidents
            if incident.asset_id in asset_ids or alert_ids.intersection(incident.alert_ids)
        ),
        key=lambda item: (item.created_at, item.id),
    )
    correlation_rows = sorted(
        (item for item in correlations if item.finding_id in finding_ids),
        key=lambda item: (item.finding_id, item.id),
    )
    related_target_ids = finding_ids | {item.id for item in correlation_rows}
    agent_rows = sorted(
        (run for run in agent_runs if run.target_id in related_target_ids),
        key=lambda item: item.id,
    )
    reviewed_ai = report_ai_sections(agent_rows)

    alert_groups = group_alerts(alert_rows)
    evidence_ids = {
        evidence_id
        for item in finding_rows
        for evidence_id in item.evidence_ids
    }
    evidence_ids.update(
        evidence_id for item in alert_rows for evidence_id in item.evidence_ids
    )
    evidence_ids.update(
        evidence_id for item in correlation_rows for evidence_id in item.evidence_ids
    )
    evidence_by_id = {
        item.id: item for item in evidence if item.id in evidence_ids
    }
    relevant_evidence = [evidence_by_id[key] for key in sorted(evidence_by_id)]

    finding_reports: list[ReportFinding] = []
    recommendation_rows: list[ReportRecommendation] = []
    for finding in finding_rows:
        asset = assets_by_id[finding.asset_id]
        priority = calculate_priority(finding, asset)
        finding_reports.append(
            ReportFinding(
                id=finding.id,
                kind=finding.kind,
                title=finding.title,
                asset=asset.name,
                severity=finding.severity,
                status=finding.status.value,
                priority_score=priority.result,
                priority_base=priority.base,
                priority_source=priority.source_of_base,
                priority_multiplier=priority.multiplier,
                solution=finding.solution,
                evidence_ids=tuple(sorted(finding.evidence_ids)),
            )
        )
        if finding.solution and finding.solution.strip():
            recommendation_rows.append(
                ReportRecommendation(
                    finding_id=finding.id,
                    finding_title=finding.title,
                    solution=finding.solution.strip(),
                )
            )

    findings_section = FindingsSection(
        vulnerabilities=_capped(
            sorted(
                (row for row in finding_reports if row.kind == FindingKind.VULNERABILITY),
                key=lambda row: (-row.priority_score, row.id),
            )
        ),
        exposures=_capped(
            sorted(
                (row for row in finding_reports if row.kind == FindingKind.EXPOSURE),
                key=lambda row: (-row.priority_score, row.id),
            )
        ),
        observations=_capped(
            sorted(
                (row for row in finding_reports if row.kind == FindingKind.OBSERVATION),
                key=lambda row: row.id,
            )
        ),
    )
    detections_section = DetectionsSection(
        alerts=_capped(
            [
                ReportAlert(
                    id=alert.id,
                    rule_id=alert.rule_id,
                    severity=alert.severity,
                    event_count=alert.total_count,
                    source_ip=str(alert.src_ip) if alert.src_ip is not None else None,
                    window_start_utc=alert.window_start.astimezone(UTC).isoformat(),
                    window_end_utc=alert.window_end.astimezone(UTC).isoformat(),
                )
                for alert in alert_rows
            ]
        ),
        alert_groups=_capped(
            [
                ReportAlertGroup(
                    id=group.id,
                    source_ip=group.src_ip,
                    asset_id=group.asset_id,
                    alert_count=len(group.alert_ids),
                    rule_ids=group.rule_ids,
                    severity=group.severity,
                    event_count=group.total_events,
                    window_start_utc=group.window_start.astimezone(UTC).isoformat(),
                    window_end_utc=group.window_end.astimezone(UTC).isoformat(),
                )
                for group in alert_groups
            ]
        ),
    )
    report_incidents = _capped(
        [
            ReportIncident(
                id=incident.id,
                title=incident.title,
                severity=incident.severity,
                status=incident.status.value,
                asset_id=incident.asset_id,
                alert_count=len(incident.alert_ids),
                finding_count=len(incident.finding_ids),
                created_at_utc=incident.created_at.astimezone(UTC).isoformat(),
            )
            for incident in incident_rows
        ]
    )
    report_correlations = _capped(
        [
            ReportCorrelation(
                id=correlation.id,
                finding_id=correlation.finding_id,
                state=correlation.state,
                state_wording=_CORRELATION_WORDING[correlation.state][0],
                interpretation=_CORRELATION_WORDING[correlation.state][1],
                score=correlation.score,
                analyst_approved=correlation.analyst_approved,
                evidence_ids=tuple(sorted(correlation.evidence_ids)),
            )
            for correlation in correlation_rows
        ]
    )
    report_mitre = MitreCoverageSection(
        covered=mitre_coverage.covered,
        not_covered=mitre_coverage.not_covered,
        not_applicable=mitre_coverage.not_applicable,
        note="Coverage reflects imported rules and sources only.",
        rows=_capped(
            [
                ReportMitreCoverage(
                    technique_id=row.technique.id,
                    technique_name=row.technique.name,
                    status=row.status,
                    rule_ids=row.rule_ids,
                    finding_ids=row.finding_ids,
                    alert_ids=row.alert_ids,
                )
                for row in sorted(mitre_coverage.rows, key=lambda row: row.technique.id)
            ]
        ),
    )
    report_blind_spots = _capped(
        sorted(
            (
                message
                for row in blind_spots
                if row.finding_id in finding_ids
                for message in row.blind_spots
            ),
            key=str.casefold,
        )
    )
    report_evidence = _capped(
        [
            ReportEvidence(
                evidence_id=item.id,
                source_file=item.source_file,
                sha256=item.content_hash,
            )
            for item in relevant_evidence
        ]
    )
    ai_reports = _capped(
        [
            ReviewedAIReportSection(
                run_id=section.run_id,
                agent_type=section.agent_type,
                target_id=section.target_id,
                reviewed_by=section.reviewed_by,
                reviewed_at_utc=section.reviewed_at.isoformat(),
                label=(
                    f"AI-generated · reviewed by {section.reviewed_by} on "
                    f"{section.reviewed_at.astimezone(UTC).date().isoformat()}"
                ),
                output=section.output,
            )
            for section in reviewed_ai
        ]
    )

    testers = sorted(
        {str(address) for asset in asset_rows for address in asset.tester_ips}
    )
    scope_lines = [project.description.strip()] if project.description.strip() else []
    scope_lines.extend(
        f"{asset.name}: {asset.authorization_note}"
        for asset in asset_rows
        if asset.authorization_note
    )
    if not scope_lines:
        scope_lines.append("No authorization or scope note was recorded.")

    confirmed_count = sum(
        row.state == CorrelationState.CONFIRMED and row.analyst_approved
        for row in correlation_rows
    )
    summary = ReportSummary(
        assets=len(asset_rows),
        findings=len(finding_rows),
        vulnerabilities=sum(item.kind == FindingKind.VULNERABILITY for item in finding_rows),
        exposures=sum(item.kind == FindingKind.EXPOSURE for item in finding_rows),
        observations=sum(item.kind == FindingKind.OBSERVATION for item in finding_rows),
        alerts=len(alert_rows),
        detection_events=sum(item.total_count for item in alert_rows),
        alert_groups=len(alert_groups),
        incidents=len(incident_rows),
        correlations=len(correlation_rows),
        confirmed_correlations=confirmed_count,
        evidence_items=len(relevant_evidence),
        reviewed_ai_sections=len(reviewed_ai),
        pending_ai_outputs_excluded=sum(
            run.review_status.value == "pending" for run in agent_rows
        ),
        rejected_ai_outputs_excluded=sum(
            run.review_status.value == "rejected" for run in agent_rows
        ),
    )

    report = ReportDocument(
        report_id="",
        included_sections=selected_sections,
        cover=ReportCover(
            project=project.name,
            utc_date=project.created_at.astimezone(UTC).date(),
            authorization_scope_note="\n".join(scope_lines),
            tester_ips=_capped(testers),
        ),
        summary=summary,
        findings=findings_section if "findings" in selected_sections else None,
        detections=detections_section if "detections" in selected_sections else None,
        incidents=report_incidents if "incidents" in selected_sections else None,
        red_to_blue=(
            RedToBlueSection(rows=report_correlations)
            if "red_to_blue" in selected_sections else None
        ),
        mitre_coverage=report_mitre if "mitre_coverage" in selected_sections else None,
        blind_spots=report_blind_spots if "blind_spots" in selected_sections else None,
        recommendations=(
            _capped(recommendation_rows) if "recommendations" in selected_sections else None
        ),
        evidence=report_evidence if "evidence" in selected_sections else None,
        methodology=(
            MethodologySection(
                methodology=(
                    "Evaluation uses self-authored synthetic data and imported project records."
                ),
                limitations=("Scores are heuristics, not probabilities.",),
            )
            if "methodology" in selected_sections else None
        ),
        ai_sections=ai_reports if "ai_sections" in selected_sections else None,
    )
    return with_report_id(report)


def with_report_id(report: ReportDocument) -> ReportDocument:
    """Recompute the content identifier after a report transformation."""
    return report.model_copy(update={"report_id": _content_hash(report)})


def _capped(rows: Iterable[_RowT]) -> CappedRows[_RowT]:
    ordered = tuple(rows)
    omitted = max(0, len(ordered) - MAX_ROWS_PER_TABLE)
    return CappedRows(
        rows=ordered[:MAX_ROWS_PER_TABLE],
        total_rows=len(ordered),
        omitted_count=omitted,
        omitted_note=f"{omitted} more not shown" if omitted else None,
    )


def _content_hash(report: ReportDocument) -> str:
    content = report.model_dump(mode="json", exclude={"report_id"})
    canonical = json.dumps(content, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()
