"""Safe report serialization tests for both export modes."""

import csv
import io
import json
from io import BytesIO

from pypdf import PdfReader

from core.models import Finding
from modules.audit.export import safe_csv_cell
from modules.reports.export import csv_tables, report_json, share_safe_report
from modules.reports.model import build_report
from modules.reports.pdf import render_pdf
from modules.soc.parsers.common import InvalidRowCollector, invalid_report_csv
from tests.test_reports_model import _demo_inputs


def test_json_contains_the_same_report_data_and_csv_has_each_table():
    report = build_report(**_demo_inputs())
    payload = json.loads(report_json(report))

    assert payload == report.model_dump(mode="json")
    assert payload["schema_version"] == 1
    files = csv_tables(report)
    assert {
        "cover.csv",
        "tester_ips.csv",
        "summary.csv",
        "findings_vulnerabilities.csv",
        "findings_exposures.csv",
        "findings_observations.csv",
        "alerts.csv",
        "alert_groups.csv",
        "incidents.csv",
        "red_to_blue.csv",
        "mitre_coverage.csv",
        "blind_spots.csv",
        "recommendations.csv",
        "evidence.csv",
        "ai_sections.csv",
    }.issubset(files)
    assert b"506 more not shown" in files["mitre_coverage.csv"]


def test_observations_export_in_their_own_section_and_csv():
    inputs = _demo_inputs()
    inputs["findings"] = [
        *inputs["findings"],
        Finding(
            id="FND-obs-export01",
            asset_id=inputs["assets"][0].id,
            title="Authentication Request Identified",
            kind="observation",
            source="zap",
            severity="info",
            base_score=5,
            evidence_ids=["EVD-report01"],
            dedup_key="f" * 64,
        ),
    ]
    report = build_report(**inputs)
    files = csv_tables(report)
    assert "FND-obs-export01" in files["findings_observations.csv"].decode()
    assert "FND-obs-export01" not in files["findings_vulnerabilities.csv"].decode()
    pdf_text = "\n".join(
        page.extract_text() or ""
        for page in PdfReader(BytesIO(render_pdf(report))).pages
    )
    assert "Observations" in pdf_text
    assert "Authentication Request Identified" in pdf_text


def test_share_safe_outputs_pseudonymize_demo_identifiers_without_losing_hashes():
    report = build_report(**_demo_inputs())
    safe_report = share_safe_report(report)
    repeated = share_safe_report(report)
    assert safe_report.report_id == repeated.report_id
    assert report_json(safe_report) == report_json(repeated)
    pdf_bytes = render_pdf(safe_report)
    pdf_text = "\n".join(
        page.extract_text() or ""
        for page in PdfReader(BytesIO(pdf_bytes)).pages
    )
    outputs = [
        report_json(safe_report),
        pdf_bytes,
        *csv_tables(safe_report).values(),
    ]
    originals = (
        "10.20.0.10",
        "10.99.0.5",
        "192.0.2.10",
        "app.example.test",
        "reviewer-1",
        "synthetic-user",
        "synthetic-user@example.test",
        "syntheticToken1234567890",
    )
    output_bytes = b"\n".join(outputs)

    for original in originals:
        assert original.encode("utf-8") not in output_bytes
        assert original not in pdf_text
    assert b"IP_" in output_bytes
    assert b"HOST_" in output_bytes
    assert b"USER_" in output_bytes
    assert b"EMAIL_" in output_bytes
    assert b"[REDACTED]" in output_bytes
    assert b"a" * 64 in output_bytes


def test_every_report_csv_cell_neutralizes_formula_and_control_prefixes():
    report = build_report(**_demo_inputs())
    finding = report.findings.vulnerabilities.rows[0]
    incident = report.incidents.rows[0]
    findings = report.findings.model_copy(
        update={
            "vulnerabilities": report.findings.vulnerabilities.model_copy(
                update={
                    "rows": (
                        finding.model_copy(update={
                            "title": "=HYPERLINK(\"https://invalid.test\",\"click\")",
                            "solution": "\t=1+1",
                        }),
                    )
                }
            )
        }
    )
    incidents = report.incidents.model_copy(
        update={"rows": (incident.model_copy(update={"title": "\r=1+1"}),)}
    )
    hostile_report = report.model_copy(update={"findings": findings, "incidents": incidents})
    files = csv_tables(hostile_report)

    finding_rows = list(csv.reader(io.StringIO(files["findings_vulnerabilities.csv"].decode())))
    finding_cells = {cell for row in finding_rows for cell in row}
    incident_rows = list(csv.reader(io.StringIO(files["incidents.csv"].decode())))
    incident_cells = {cell for row in incident_rows for cell in row}
    assert "'=HYPERLINK(\"https://invalid.test\",\"click\")" in finding_cells
    assert "'\t=1+1" in finding_cells
    assert "'\r=1+1" in incident_cells
    for dangerous in ("=formula", "+formula", "-formula", "@formula", "\tformula", "\rformula"):
        assert safe_csv_cell(dangerous) == f"'{dangerous}"


def test_invalid_row_csv_export_neutralizes_formula_reasons():
    collector = InvalidRowCollector()
    collector.add(7, "=HYPERLINK(\"https://invalid.test\",\"click\")", "untrusted row")
    report = collector.report(total_lines=7, parsed=6)

    rows = list(csv.reader(io.StringIO(invalid_report_csv(report).decode("utf-8"))))

    assert rows[1] == ["7", "'=HYPERLINK(\"https://invalid.test\",\"click\")"]
