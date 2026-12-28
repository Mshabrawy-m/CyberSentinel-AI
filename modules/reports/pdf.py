"""In-memory ReportLab rendering for deterministic project reports."""

from __future__ import annotations

import re
import unicodedata
from functools import lru_cache
from io import BytesIO
from pathlib import Path
from xml.sax.saxutils import escape

import reportlab
from reportlab.lib import colors
from reportlab.lib.enums import TA_LEFT
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.ttfonts import TTFont
from reportlab.platypus import (
    LongTable,
    Paragraph,
    SimpleDocTemplate,
    Spacer,
    TableStyle,
)

from core.models import Severity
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
    ReportModel,
    ReportRecommendation,
    ReviewedAIReportSection,
)
from ui.theme.tokens import PALETTE, SEVERITY_COLORS

_PAGE_MARGIN = 40
_LONG_TOKEN_SIZE = 48
_CONTROL_CATEGORIES = {"Cc", "Cf", "Cs"}
_SEVERITY_HEX = {
    severity: SEVERITY_COLORS[severity].accent
    for severity in Severity
}


@lru_cache(maxsize=1)
def _register_report_fonts() -> None:
    font_dir = Path(reportlab.__file__).parent / "fonts"
    pdfmetrics.registerFont(TTFont("ReportSans", str(font_dir / "Vera.ttf")))
    pdfmetrics.registerFont(TTFont("ReportSans-Bold", str(font_dir / "VeraBd.ttf")))
    pdfmetrics.registerFont(TTFont("ReportSans-Italic", str(font_dir / "VeraIt.ttf")))
    pdfmetrics.registerFont(TTFont("ReportSans-BoldItalic", str(font_dir / "VeraBI.ttf")))
    pdfmetrics.registerFontFamily(
        "ReportSans",
        normal="ReportSans",
        bold="ReportSans-Bold",
        italic="ReportSans-Italic",
        boldItalic="ReportSans-BoldItalic",
    )


def render_pdf(report: ReportDocument) -> bytes:
    """Render a report into memory; no output files or temporary paths are created."""
    _register_report_fonts()
    stream = BytesIO()
    doc = SimpleDocTemplate(
        stream,
        pagesize=A4,
        leftMargin=_PAGE_MARGIN,
        rightMargin=_PAGE_MARGIN,
        topMargin=58,
        bottomMargin=42,
        pageCompression=0,
    )
    story = _build_story(report, doc.width)

    def draw_page(canvas, document) -> None:
        canvas.saveState()
        canvas.setFillColor(colors.HexColor(PALETTE["text"]))
        canvas.setStrokeColor(colors.HexColor(PALETTE["text"]))
        canvas.setFont("ReportSans", 7)
        project = _plain_text(report.cover.project)
        canvas.drawString(_PAGE_MARGIN, A4[1] - 25, project[:72])
        canvas.setFont("Courier", 6)
        canvas.drawRightString(A4[0] - _PAGE_MARGIN, A4[1] - 25, report.report_id)
        canvas.setLineWidth(0.45)
        canvas.line(_PAGE_MARGIN, A4[1] - 32, A4[0] - _PAGE_MARGIN, A4[1] - 32)
        canvas.setFont("ReportSans", 7)
        canvas.drawRightString(
            A4[0] - _PAGE_MARGIN,
            22,
            f"Page {document.page}",
        )
        canvas.restoreState()

    doc.build(story, onFirstPage=draw_page, onLaterPages=draw_page)
    return stream.getvalue()


def _build_story(report: ReportDocument, table_width: float) -> list[object]:
    base = getSampleStyleSheet()
    styles = {
        "title": ParagraphStyle(
            "ReportTitle",
            parent=base["Title"],
            fontName="ReportSans-Bold",
            fontSize=20,
            leading=25,
            textColor=colors.HexColor(PALETTE["text"]),
            alignment=TA_LEFT,
            spaceAfter=8,
        ),
        "section": ParagraphStyle(
            "ReportSection",
            parent=base["Heading2"],
            fontName="ReportSans-Bold",
            fontSize=12,
            leading=16,
            textColor=colors.HexColor(PALETTE["text"]),
            spaceBefore=12,
            spaceAfter=6,
            keepWithNext=True,
        ),
        "body": ParagraphStyle(
            "ReportBody",
            parent=base["BodyText"],
            fontName="ReportSans",
            fontSize=8,
            leading=11,
            textColor=colors.HexColor(PALETTE["text"]),
            spaceAfter=5,
            wordWrap="CJK",
        ),
        "table": ParagraphStyle(
            "ReportTable",
            parent=base["BodyText"],
            fontName="ReportSans",
            fontSize=7,
            leading=9,
            textColor=colors.HexColor(PALETTE["text"]),
            wordWrap="CJK",
        ),
        "mono": ParagraphStyle(
            "ReportMono",
            parent=base["BodyText"],
            fontName="Courier",
            fontSize=6,
            leading=8,
            textColor=colors.HexColor(PALETTE["text"]),
            wordWrap="CJK",
        ),
        "header": ParagraphStyle(
            "ReportTableHeader",
            parent=base["BodyText"],
            fontName="ReportSans-Bold",
            fontSize=7,
            leading=9,
            textColor=colors.HexColor(PALETTE["text"]),
            wordWrap="CJK",
        ),
    }

    story: list[object] = [
        _paragraph("CyberSentinel assessment report", styles["title"]),
        _section_heading("Cover", styles["section"]),
        _table(
            ("Project", "UTC date", "Authorization and scope"),
            ((
                report.cover.project,
                report.cover.utc_date.isoformat(),
                report.cover.authorization_scope_note,
            ),),
            (0.22, 0.13, 0.65),
            table_width,
            styles,
        ),
        Spacer(1, 8),
        _section_heading("Tester IPs", styles["section"]),
        _capped_table(("Tester IP",), report.cover.tester_ips, (1.0,), table_width, styles),
        _section_heading("Summary", styles["section"]),
        _table(
            ("Measure", "Count"),
            tuple((key.replace("_", " ").capitalize(), value)
                  for key, value in report.summary.model_dump().items()),
            (0.78, 0.22),
            table_width,
            styles,
        ),
    ]

    if report.findings:
        story.append(_section_heading("Findings by priority", styles["section"]))
        story.append(_section_heading("Vulnerabilities", styles["body"]))
        story.append(_findings_table(report.findings.vulnerabilities, table_width, styles))
        story.append(_section_heading("Exposures", styles["body"]))
        story.append(_findings_table(report.findings.exposures, table_width, styles))
        story.append(_section_heading("Observations", styles["body"]))
        story.append(_findings_table(report.findings.observations, table_width, styles))

    if report.detections:
        story.append(_section_heading("Detections and alert groups", styles["section"]))
        story.append(_section_heading("Detections", styles["body"]))
        story.append(_capped_table(
            ("ID", "Rule", "Severity", "Events", "Source IP", "Window (UTC)"),
            report.detections.alerts,
            (0.15, 0.13, 0.12, 0.09, 0.17, 0.34),
            table_width,
            styles,
            mono_columns={0, 1, 4},
            severity_column=2,
        ))
        story.append(_section_heading("Alert groups", styles["body"]))
        story.append(_capped_table(
            ("ID", "Source IP", "Asset", "Rules", "Severity", "Events"),
            report.detections.alert_groups,
            (0.16, 0.14, 0.16, 0.22, 0.14, 0.18),
            table_width,
            styles,
            mono_columns={0, 1, 2, 3},
            severity_column=4,
        ))

    if report.incidents:
        story.append(_section_heading("Incidents", styles["section"]))
        story.append(_capped_table(
            ("ID", "Incident", "Severity", "Status", "Alerts / findings"),
            report.incidents,
            (0.16, 0.36, 0.14, 0.18, 0.16),
            table_width,
            styles,
            mono_columns={0},
            severity_column=2,
        ))

    if report.red_to_blue:
        story.append(_section_heading("Red-to-Blue results", styles["section"]))
        story.append(_correlation_table(report.red_to_blue.rows, table_width, styles))

    if report.mitre_coverage:
        story.append(_section_heading("MITRE coverage", styles["section"]))
        story.append(_paragraph(report.mitre_coverage.note, styles["body"]))
        story.append(_table(
            ("Covered", "Not covered", "Not applicable"),
            ((report.mitre_coverage.covered, report.mitre_coverage.not_covered,
              report.mitre_coverage.not_applicable),),
            (0.34, 0.33, 0.33),
            table_width,
            styles,
        ))
        story.append(_capped_table(
            ("Technique", "Name", "Status", "Rule / finding / alert IDs"),
            report.mitre_coverage.rows,
            (0.14, 0.28, 0.17, 0.41),
            table_width,
            styles,
            mono_columns={0, 3},
        ))

    if report.blind_spots:
        story.append(_section_heading("Blind spots", styles["section"]))
        story.append(_capped_table(
            ("Observation",), report.blind_spots, (1.0,), table_width, styles
        ))

    if report.recommendations:
        story.append(_section_heading("Recommendations", styles["section"]))
        story.append(_capped_table(
            ("Finding", "Recommendation"),
            report.recommendations,
            (0.25, 0.75),
            table_width,
            styles,
            mono_columns={0},
        ))

    if report.evidence:
        story.append(_section_heading("Evidence appendix", styles["section"]))
        story.append(_capped_table(
            ("Evidence ID", "Source file", "SHA-256"),
            report.evidence,
            (0.20, 0.28, 0.52),
            table_width,
            styles,
            mono_columns={0, 2},
        ))

    if report.methodology:
        story.append(_section_heading("Methodology and limitations", styles["section"]))
        story.append(_paragraph(report.methodology.methodology, styles["body"]))
        for limitation in report.methodology.limitations:
            story.append(_paragraph(limitation, styles["body"]))

    if report.ai_sections:
        story.append(_section_heading("Reviewed AI sections", styles["section"]))
        for section in report.ai_sections.rows:
            story.append(_paragraph(section.label, styles["body"]))
            story.append(_table(
                ("Agent", "Target", "Output"),
                ((section.agent_type, section.target_id, section.output),),
                (0.16, 0.20, 0.64),
                table_width,
                styles,
                mono_columns={1},
            ))
        if report.ai_sections.omitted_note:
            story.append(_paragraph(report.ai_sections.omitted_note, styles["body"]))

    return story


def _findings_table(
    rows: CappedRows[ReportFinding],
    width: float,
    styles: dict[str, ParagraphStyle],
) -> LongTable:
    data = [
        ("ID", "Finding / asset", "Severity", "Priority and breakdown"),
        *(
            (
                row.id,
                f"{row.title}\nAsset: {row.asset}",
                _severity_value(row.severity),
                (
                    f"Result {row.priority_score:g}; base {row.priority_base:g}; "
                        f"multiplier {row.priority_multiplier:g}; source {row.priority_source}; "
                    f"solution: {row.solution or 'not supplied'}; "
                    f"evidence: {', '.join(row.evidence_ids)}"
                ),
            )
            for row in rows.rows
        ),
    ]
    if rows.omitted_note:
        data.append((rows.omitted_note, "", "", ""))
    return _table(
        data[0],
        data[1:],
        (0.16, 0.32, 0.12, 0.40),
        width,
        styles,
        mono_columns={0},
        severity_column=2,
    )


def _correlation_table(
    rows: CappedRows[ReportCorrelation],
    width: float,
    styles: dict[str, ParagraphStyle],
) -> LongTable:
    values = [
        ("ID / finding", "State", "Interpretation", "Score / approved / evidence"),
        *(
            (
                f"{row.id}\n{row.finding_id}",
                row.state_wording,
                row.interpretation,
                f"{row.score}/100 · approved: {row.analyst_approved} · "
                f"{', '.join(row.evidence_ids)}",
            )
            for row in rows.rows
        ),
    ]
    if rows.omitted_note:
        values.append((rows.omitted_note, "", "", ""))
    return _table(
        values[0],
        values[1:],
        (0.22, 0.15, 0.37, 0.26),
        width,
        styles,
        mono_columns={0, 3},
    )


def _capped_table(
    headers: tuple[str, ...],
    rows: CappedRows,
    ratios: tuple[float, ...],
    width: float,
    styles: dict[str, ParagraphStyle],
    *,
    mono_columns: set[int] | None = None,
    severity_column: int | None = None,
) -> LongTable:
    values = [headers, *[_display_row(row) for row in rows.rows]]
    if rows.omitted_note:
        values.append((rows.omitted_note, *("" for _ in range(len(headers) - 1))))
    table = _table(
        values[0],
        values[1:],
        ratios,
        width,
        styles,
        mono_columns=mono_columns,
        severity_column=severity_column,
    )
    return table


def _display_row(row: object) -> tuple[object, ...]:
    if isinstance(row, ReportAlert):
        return (
            row.id,
            row.rule_id,
            row.severity.value,
            row.event_count,
            row.source_ip or "",
            f"{row.window_start_utc} to {row.window_end_utc}",
        )
    if isinstance(row, ReportAlertGroup):
        return (
            row.id,
            row.source_ip,
            row.asset_id,
            ", ".join(row.rule_ids),
            row.severity.value,
            row.event_count,
        )
    if isinstance(row, ReportIncident):
        return (
            row.id,
            row.title,
            row.severity.value,
            row.status,
            f"{row.alert_count} alerts / {row.finding_count} findings",
        )
    if isinstance(row, ReportMitreCoverage):
        identifiers = (
            *row.rule_ids,
            *row.finding_ids,
            *row.alert_ids,
        )
        return row.technique_id, row.technique_name, row.status, ", ".join(identifiers)
    if isinstance(row, ReportRecommendation):
        return row.finding_id, row.solution
    if isinstance(row, ReportEvidence):
        return row.evidence_id, row.source_file, row.sha256
    if isinstance(row, ReviewedAIReportSection):
        return row.agent_type, row.target_id, row.output
    if isinstance(row, ReportModel):
        return tuple(row.model_dump(mode="json").values())
    return (row,)


def _table(
    headers: tuple[str, ...],
    rows: tuple[tuple[object, ...], ...] | list[tuple[object, ...]],
    ratios: tuple[float, ...],
    width: float,
    styles: dict[str, ParagraphStyle],
    *,
    mono_columns: set[int] | None = None,
    severity_column: int | None = None,
) -> LongTable:
    mono = mono_columns or set()
    cells = [[_paragraph(value, styles["header"]) for value in headers]]
    for row in rows:
        cell_row = []
        for index, value in enumerate(row):
            if severity_column == index:
                try:
                    value = _severity_value(Severity(str(value).casefold()))
                except ValueError:
                    pass
            style = styles["mono"] if index in mono else styles["table"]
            cell_row.append(
                value if isinstance(value, Paragraph) else _paragraph(value, style)
            )
        cells.append(cell_row)
    table = LongTable(
        cells,
        colWidths=[width * ratio for ratio in ratios],
        repeatRows=1,
        splitByRow=True,
        hAlign="LEFT",
    )
    table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor(PALETTE["sunken"])),
        ("TEXTCOLOR", (0, 0), (-1, -1), colors.HexColor(PALETTE["text"])),
        ("LINEBELOW", (0, 0), (-1, 0), 0.7, colors.HexColor(PALETTE["text"])),
        ("GRID", (0, 1), (-1, -1), 0.25, colors.HexColor(PALETTE["border"])),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("LEFTPADDING", (0, 0), (-1, -1), 4),
        ("RIGHTPADDING", (0, 0), (-1, -1), 4),
        ("TOPPADDING", (0, 0), (-1, -1), 4),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
    ]))
    return table


def _severity_value(value: Severity) -> Paragraph:
    color = _SEVERITY_HEX[value]
    return _paragraph(
        value.value.capitalize(),
        ParagraphStyle(
            f"Severity-{value.value}",
            fontName="ReportSans-Bold",
            fontSize=7,
            leading=9,
            textColor=colors.HexColor(color),
        ),
    )


def _section_heading(value: str, style: ParagraphStyle) -> Paragraph:
    return _paragraph(value, style)


def _paragraph(value: object, style: ParagraphStyle) -> Paragraph:
    return Paragraph(_escaped_paragraph_text(value), style)


def _escaped_paragraph_text(value: object) -> str:
    text = _plain_text(value)
    tokens = re.split(r"(\s+)", text)
    escaped_tokens = []
    for token in tokens:
        if token.isspace() or not token:
            escaped_tokens.append(escape(token))
            continue
        chunks = [
            token[index:index + _LONG_TOKEN_SIZE]
            for index in range(0, len(token), _LONG_TOKEN_SIZE)
        ]
        escaped_tokens.append("<br/>".join(escape(chunk) for chunk in chunks))
    return "".join(escaped_tokens) or " "


def _plain_text(value: object) -> str:
    raw = str(value)
    clean = "".join(
        " " if character in "\t\r\n" else character
        for character in raw
        if character in "\t\r\n"
        or unicodedata.category(character) not in _CONTROL_CATEGORIES
    )
    return " ".join(clean.split())
