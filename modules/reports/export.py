"""Safe Full and Share-safe JSON/CSV serialization for report snapshots."""

from __future__ import annotations

import csv
import io
import json

from core.redaction import Redactor
from modules.audit.export import safe_csv_cell
from modules.reports.model import (
    CappedRows,
    ReportAlert,
    ReportAlertGroup,
    ReportCorrelation,
    ReportDocument,
    ReportEvidence,
    ReportFinding,
    ReportIncident,
    ReportMitreCoverage,
    ReportRecommendation,
    ReportSummary,
    ReviewedAIReportSection,
    with_report_id,
)

_USER_FIELDS = {"actor", "reviewed_by", "user", "username", "account"}
_HASH_FIELDS = {"sha256", "report_id"}


def share_safe_report(report: ReportDocument) -> ReportDocument:
    """Pseudonymize user identifiers and redact tokens without exporting mappings."""
    redactor = Redactor()
    payload = _redact_value(report.model_dump(mode="json"), redactor)
    if isinstance(payload, dict) and isinstance(payload.get("ai_sections"), dict):
        ai_section = payload["ai_sections"]
        rows = ai_section.get("rows", [])
        if isinstance(rows, list):
            for row in rows:
                if isinstance(row, dict):
                    actor = row.get("reviewed_by", "")
                    date = str(row.get("reviewed_at_utc", ""))[:10]
                    row["label"] = f"AI-generated · reviewed by {actor} on {date}"
    transformed = ReportDocument.model_validate(payload)
    return with_report_id(transformed)


def report_json(report: ReportDocument) -> bytes:
    payload = report.model_dump(mode="json")
    return json.dumps(
        payload,
        ensure_ascii=False,
        sort_keys=True,
        indent=2,
        allow_nan=False,
    ).encode("utf-8")


def csv_tables(report: ReportDocument) -> dict[str, bytes]:
    """Return one formula-safe CSV byte stream for every report table."""
    tables: dict[str, tuple[CappedRows, tuple[str, ...]]] = {
        "cover": (
            _single_row({
                "project": report.cover.project,
                "utc_date": report.cover.utc_date.isoformat(),
                "authorization_scope_note": report.cover.authorization_scope_note,
            }),
            ("project", "utc_date", "authorization_scope_note"),
        ),
        "tester_ips": (report.cover.tester_ips, ("value",)),
        "summary": (
            _single_row(report.summary.model_dump(mode="json")),
            tuple(ReportSummary.model_fields),
        ),
    }
    if report.findings:
        columns = tuple(ReportFinding.model_fields)
        tables["findings_vulnerabilities"] = (report.findings.vulnerabilities, columns)
        tables["findings_exposures"] = (report.findings.exposures, columns)
        tables["findings_observations"] = (report.findings.observations, columns)
    if report.detections:
        tables["alerts"] = (report.detections.alerts, tuple(ReportAlert.model_fields))
        tables["alert_groups"] = (
            report.detections.alert_groups,
            tuple(ReportAlertGroup.model_fields),
        )
    if report.incidents:
        tables["incidents"] = (report.incidents, tuple(ReportIncident.model_fields))
    if report.red_to_blue:
        tables["red_to_blue"] = (
            report.red_to_blue.rows,
            tuple(ReportCorrelation.model_fields),
        )
    if report.mitre_coverage:
        tables["mitre_coverage"] = (
            report.mitre_coverage.rows,
            tuple(ReportMitreCoverage.model_fields),
        )
    if report.blind_spots:
        tables["blind_spots"] = (report.blind_spots, ("value",))
    if report.recommendations:
        tables["recommendations"] = (
            report.recommendations,
            tuple(ReportRecommendation.model_fields),
        )
    if report.evidence:
        tables["evidence"] = (report.evidence, tuple(ReportEvidence.model_fields))
    if report.ai_sections:
        tables["ai_sections"] = (
            report.ai_sections,
            tuple(ReviewedAIReportSection.model_fields),
        )
    return {
        f"{name}.csv": _serialize_table(rows, headers)
        for name, (rows, headers) in tables.items()
    }


def _single_row(values: dict[str, object]) -> CappedRows[dict[str, object]]:
    return CappedRows(rows=(values,), total_rows=1, omitted_count=0, omitted_note=None)


def _serialize_table(rows: CappedRows, headers: tuple[str, ...]) -> bytes:
    serialized_rows = [
        row if isinstance(row, dict)
        else row.model_dump(mode="json") if hasattr(row, "model_dump")
        else {"value": row}
        for row in rows.rows
    ]
    output = io.StringIO(newline="")
    writer = csv.writer(output, lineterminator="\r\n")
    writer.writerow([safe_csv_cell(header) for header in headers])
    for row in serialized_rows:
        writer.writerow([safe_csv_cell(_csv_value(row.get(header))) for header in headers])
    if rows.omitted_note:
        writer.writerow(
            [safe_csv_cell(rows.omitted_note), *("" for _ in range(len(headers) - 1))]
        )
    return output.getvalue().encode("utf-8")


def _csv_value(value: object) -> str:
    if value is None:
        return ""
    if isinstance(value, dict | list | tuple):
        return json.dumps(value, ensure_ascii=False, sort_keys=True)
    return str(value)


def _redact_value(value: object, redactor: Redactor, key: str = "") -> object:
    normalized_key = key.casefold().replace("-", "_")
    if normalized_key in _HASH_FIELDS:
        return value
    if isinstance(value, dict):
        return {
            str(child_key): _redact_value(child_value, redactor, str(child_key))
            for child_key, child_value in value.items()
        }
    if isinstance(value, list):
        return [_redact_value(item, redactor, key) for item in value]
    if isinstance(value, str):
        if normalized_key in _USER_FIELDS:
            return redactor.redact({"user": value})["user"]
        return redactor.redact_text(value)
    return value
