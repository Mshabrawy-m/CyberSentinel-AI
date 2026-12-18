"""PDF report layout, text safety, and resource-budget tests."""

import time
from io import BytesIO

from pypdf import PdfReader

from modules.reports.model import build_report
from modules.reports.pdf import render_pdf
from tests.test_reports_model import _demo_inputs


def _extract_text(pdf_bytes: bytes) -> str:
    return "\n".join(page.extract_text() or "" for page in PdfReader(BytesIO(pdf_bytes)).pages)


def test_demo_pdf_contains_report_sections_and_limitations():
    report = build_report(**_demo_inputs())
    text = _extract_text(render_pdf(report))

    assert report.cover.project in text
    assert report.report_id in text
    assert "Page 1" in text
    for required in (
        "Cover",
        "Summary",
        "Findings by priority",
        "Vulnerabilities",
        "Exposures",
        "Detections and alert groups",
        "Incidents",
        "Red-to-Blue results",
        "MITRE coverage",
        "Blind spots",
        "Recommendations",
        "Evidence appendix",
        "Methodology and limitations",
        "Coverage reflects imported rules and sources only.",
        "Scores are heuristics, not probabilities.",
        "Evaluation uses self-authored synthetic data",
        "AI-generated · reviewed by reviewer-1 on 2026-12-18",
    ):
        assert required in text


def test_pdf_escapes_hostile_markup_and_wraps_unicode_long_tokens():
    report = build_report(**_demo_inputs())
    finding = report.findings.vulnerabilities.rows[0]
    hostile = (
        "<b>hostile</b> <font color='red'>text</font> "
        "<a href='https://invalid.test'>link</a> "
        "<img src='file:///not-read'> Café Ω "
        + "X" * 180
    )
    updated_finding = finding.model_copy(update={"title": hostile, "solution": hostile})
    findings = report.findings.model_copy(
        update={
            "vulnerabilities": report.findings.vulnerabilities.model_copy(
                update={"rows": (updated_finding,)}
            )
        }
    )
    hostile_report = report.model_copy(
        update={
            "cover": report.cover.model_copy(
                update={"project": hostile, "authorization_scope_note": hostile}
            ),
            "findings": findings,
        }
    )

    text = _extract_text(render_pdf(hostile_report))
    compact = "".join(text.split())
    assert "<b>hostile</b>" in text
    assert "<font color='red'>text</font>" in text
    assert "<a href='https://invalid.test'>link</a>" in text
    assert "<img src='file:///not-read'>" in text
    assert "Café" in text and "Ω" in text
    assert "X" * 180 in compact


def test_demo_pdf_meets_runtime_and_size_budgets():
    report = build_report(**_demo_inputs())
    started = time.perf_counter()
    pdf_bytes = render_pdf(report)
    elapsed = time.perf_counter() - started

    assert elapsed < 10
    assert len(pdf_bytes) < 5 * 1024 * 1024
