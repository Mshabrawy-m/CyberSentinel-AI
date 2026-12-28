"""Deterministic report assembly tests using the shipped synthetic demo records."""

import json
from datetime import UTC, datetime

import pandas as pd

from core.models import (
    AgentReviewStatus,
    AgentRun,
    AgentRunStatus,
    Alert,
    Asset,
    Correlation,
    CorrelationScore,
    CorrelationState,
    Evidence,
    Finding,
    Incident,
    Project,
)
from modules.correlation.coverage import analyze_coverage
from modules.mitre import load_mitre_service
from modules.pentest.parsers import parse_nmap_xml, parse_zap_json
from modules.reports.model import MAX_ROWS_PER_TABLE, REPORT_SECTIONS, build_report
from tools.gen_demo_data import build_demo_files

REPORT_TIME = datetime(2026, 12, 18, tzinfo=UTC)
EVIDENCE_ID = "EVD-report01"


def _demo_inputs():
    files = build_demo_files(281)
    project = Project(
        id="PRJ-report",
        name="Synthetic report project",
        description="Clearly labeled synthetic assessment.",
        created_at=REPORT_TIME,
    )
    asset = Asset(
        id="AST-report",
        project_id=project.id,
        name="Synthetic app app.example.test",
        type="web",
        ips=["10.20.0.10"],
        hostnames=["app.example.test"],
        base_url="https://app.example.test",
        criticality="medium",
        in_scope=True,
        authorization_note="Synthetic demonstration; no real target.",
        tester_ips=["10.99.0.5"],
    )
    parsed_reports = (
        parse_nmap_xml(files["nmap_demo.xml"], "nmap_demo.xml", asset.id),
        parse_zap_json(files["zap_demo.json"], "zap_demo.json", asset.id),
    )
    finding_rows = [
        item.model_copy(update={"scan_at": REPORT_TIME})
        for parsed in parsed_reports
        for item in parsed.findings
    ]
    evidence_rows = [item for parsed in parsed_reports for item in parsed.evidence]
    fixed_findings = [
        finding.model_copy(update={
            "evidence_ids": [*finding.evidence_ids, EVIDENCE_ID]
        }) if index == 0 else finding
        for index, finding in enumerate(finding_rows)
    ]

    sample_evidence = Evidence(
        id=EVIDENCE_ID,
        source_file="demo_source.log",
        content_hash="a" * 64,
        locator="row:1",
    )
    evidence_rows.append(sample_evidence)
    alert = Alert(
        id="ALT-report01",
        rule_id="R004",
        rule_version="1",
        asset_id=asset.id,
        src_ip="192.0.2.10",
        event_ids=["EVT-report01"],
        evidence_ids=[EVIDENCE_ID],
        severity="high",
        total_count=4,
        window_start=REPORT_TIME,
        window_end=REPORT_TIME,
    )
    incident = Incident(
        id="INC-report01",
        title="Synthetic review",
        severity="high",
        alert_ids=[alert.id],
        asset_id=asset.id,
        finding_ids=[fixed_findings[0].id],
        created_at=REPORT_TIME,
    )
    correlations = [
        Correlation(
            id=f"COR-report-{index}",
            finding_id=fixed_findings[0].id,
            state=state,
            score=90 if state == CorrelationState.CONFIRMED else 45,
            score_breakdown=CorrelationScore(
                time=20,
                indicators=25 if state == CorrelationState.CONFIRMED else 0,
                pattern=25 if state == CorrelationState.CONFIRMED else 0,
                independent_sources=20 if state == CorrelationState.CONFIRMED else 0,
                penalty=0,
            ),
            evidence_ids=[EVIDENCE_ID],
            analyst_approved=state == CorrelationState.CONFIRMED,
            independent_source_count=2 if state == CorrelationState.CONFIRMED else 0,
            direct_indicator=state == CorrelationState.CONFIRMED,
        )
        for index, state in enumerate(CorrelationState)
    ]
    runs = [
        AgentRun(
            id="RUN-accepted",
            agent_name="analyst",
            agent_type="analyst",
            status=AgentRunStatus.COMPLETED,
            input_ref="b" * 64,
            target_id=fixed_findings[0].id,
            evidence_ids=[EVIDENCE_ID],
            output=_analyst_json(),
            review_status=AgentReviewStatus.ACCEPTED,
            reviewed_by="reviewer-1",
            review_note="Checked against the supplied evidence.",
            reviewed_at=REPORT_TIME,
        ),
        AgentRun(
            id="RUN-pending",
            agent_name="analyst",
            agent_type="analyst",
            status=AgentRunStatus.COMPLETED,
            input_ref="c" * 64,
            target_id=fixed_findings[0].id,
            evidence_ids=[EVIDENCE_ID],
            output=_analyst_json(),
        ),
        AgentRun(
            id="RUN-rejected",
            agent_name="analyst",
            agent_type="analyst",
            status=AgentRunStatus.COMPLETED,
            input_ref="d" * 64,
            target_id=fixed_findings[0].id,
            evidence_ids=[EVIDENCE_ID],
            output=_analyst_json(),
            review_status=AgentReviewStatus.REJECTED,
            reviewed_by="reviewer-2",
            review_note="Rejected unsupported wording.",
            reviewed_at=REPORT_TIME,
        ),
    ]
    coverage = load_mitre_service().coverage_matrix(fixed_findings, [alert])
    blind_spots = analyze_coverage(
        fixed_findings,
        pd.DataFrame(columns=["asset_id", "source_type"]),
    )
    return {
        "project": project,
        "assets": [asset],
        "findings": fixed_findings,
        "alerts": [alert],
        "incidents": [incident],
        "correlations": correlations,
        "evidence": evidence_rows,
        "agent_runs": runs,
        "mitre_coverage": coverage,
        "blind_spots": blind_spots,
    }


def _analyst_json():
    return json.dumps(
        {
            "summary": "A synthetic finding was observed.",
            "likely_impact": "Impact is not established.",
            "evidence_ids": [EVIDENCE_ID],
            "known": [
                "User=synthetic-user; contact synthetic-user@example.test; "
                "token=syntheticToken1234567890 was in synthetic data."
            ],
            "unknown": ["Whether it was exploited."],
            "not_proven": ["Successful exploitation."],
            "recommended_checks": ["Review the affected endpoint."],
            "confidence": 0.6,
        }
    )


def test_observations_get_their_own_section_and_are_not_vulnerabilities():
    inputs = _demo_inputs()
    observation = Finding(
        id="FND-obs-report01",
        asset_id=inputs["assets"][0].id,
        title="Authentication Request Identified",
        kind="observation",
        source="zap",
        severity="info",
        base_score=5,
        evidence_ids=[EVIDENCE_ID],
        dedup_key="f" * 64,
        scan_at=REPORT_TIME,
    )
    inputs["findings"] = [*inputs["findings"], observation]
    report = build_report(**inputs)

    assert report.summary.findings == 3
    assert report.summary.vulnerabilities == 1
    assert report.summary.exposures == 1
    assert report.summary.observations == 1
    assert report.findings and report.findings.observations.total_rows == 1
    assert report.findings.observations.rows[0].id == observation.id
    assert observation.id not in [row.id for row in report.findings.vulnerabilities.rows]
    assert any(item.evidence_id == EVIDENCE_ID for item in report.evidence.rows)


def test_demo_report_is_deterministic_and_contains_required_sections():
    inputs = _demo_inputs()
    report = build_report(**inputs)
    repeated = build_report(**inputs)

    assert report.report_id == repeated.report_id
    assert report.model_dump(mode="json") == repeated.model_dump(mode="json")
    assert report.cover.utc_date.isoformat() == "2026-12-18"
    assert report.summary.findings == 2
    assert report.summary.vulnerabilities == 1
    assert report.summary.exposures == 1
    assert report.summary.observations == 0
    assert report.summary.alerts == 1
    assert report.summary.alert_groups == 1
    assert report.findings and report.findings.vulnerabilities.total_rows == 1
    assert report.findings.exposures.total_rows == 1
    assert report.findings.observations.total_rows == 0
    assert report.detections and report.detections.alerts.rows[0].rule_id == "R004"
    assert report.incidents and report.incidents.rows[0].id == "INC-report01"
    assert report.mitre_coverage
    assert report.mitre_coverage.note == "Coverage reflects imported rules and sources only."
    assert len(report.mitre_coverage.rows.rows) == MAX_ROWS_PER_TABLE
    assert report.mitre_coverage.rows.omitted_note == "506 more not shown"
    assert report.recommendations and report.recommendations.total_rows == 1
    assert report.recommendations.rows[0].solution
    assert report.evidence
    assert any(row.sha256 == "a" * 64 for row in report.evidence.rows)
    assert all(not hasattr(row, "excerpt") for row in report.evidence.rows)
    assert report.methodology
    assert report.methodology.limitations == ("Scores are heuristics, not probabilities.",)
    assert report.ai_sections and [row.run_id for row in report.ai_sections.rows] == [
        "RUN-accepted"
    ]
    assert report.ai_sections.rows[0].label == (
        "AI-generated · reviewed by reviewer-1 on 2026-12-18"
    )
    assert report.summary.pending_ai_outputs_excluded == 1
    assert report.summary.rejected_ai_outputs_excluded == 1


def test_red_to_blue_wording_is_state_specific_and_never_claims_unproven_success():
    report = build_report(**_demo_inputs())
    assert report.red_to_blue
    labels = {
        row.state: (row.state_wording, row.interpretation)
        for row in report.red_to_blue.rows.rows
    }
    assert labels[CorrelationState.NO_RELATED_EVIDENCE][0] == "No related evidence"
    assert labels[CorrelationState.POTENTIALLY_RELATED][0] == "Potentially related"
    assert labels[CorrelationState.CORROBORATED][0] == "Corroborated"
    assert labels[CorrelationState.CONFIRMED][0] == "Confirmed"
    for row in report.red_to_blue.rows.rows:
        text = f"{row.state_wording} {row.interpretation}".casefold()
        if row.state != CorrelationState.CONFIRMED or not row.analyst_approved:
            assert "exploited" not in text
            assert "attack succeeded" not in text


def test_empty_section_selection_is_respected_and_unknown_sections_fail():
    inputs = _demo_inputs()
    report = build_report(**inputs, included_sections=[])
    assert report.included_sections == ()
    assert report.cover and report.summary
    assert all(getattr(report, section) is None for section in REPORT_SECTIONS)

    try:
        build_report(**inputs, included_sections=["not-a-section"])
    except ValueError as exc:
        assert "unknown report sections" in str(exc)
    else:
        raise AssertionError("unknown sections must fail explicitly")
