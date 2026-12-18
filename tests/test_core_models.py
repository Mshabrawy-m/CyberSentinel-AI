"""Domain-model acceptance and rejection tests."""

from datetime import datetime, timezone

import pytest
from pydantic import ValidationError

from core.models import (
    AgentRun,
    Alert,
    Asset,
    AuditLog,
    Correlation,
    CorrelationScore,
    Evidence,
    Finding,
    Incident,
    Project,
    SecurityEvent,
)


def test_valid_domain_entities_pass_validation() -> None:
    project = Project(id="PRJ-a1b2c3d4", name="Assessment")
    asset = Asset(
        id="AST-a1b2c3d4",
        project_id=project.id,
        name="Web app",
        type="web",
        ips=["192.0.2.10"],
        hostnames=["app.example.test"],
        base_url="https://app.example.test",
        criticality="high",
        in_scope=True,
        authorization_note="Written authorization on file",
        tester_ips=["198.51.100.7"],
    )
    evidence = Evidence(
        id="EVD-a1b2c3d4",
        source_file="scan.json",
        content_hash="a" * 64,
        locator="site[0].alerts[0]",
    )
    finding = Finding(
        id="FND-a1b2c3d4",
        asset_id=asset.id,
        title="Input validation issue",
        kind="vulnerability",
        source="zap",
        severity="high",
        base_score=8.1,
        cve_list=["CVE-2024-1234"],
        evidence_ids=[evidence.id],
        dedup_key="b" * 64,
    )
    event = SecurityEvent(
        id="EVT-a1b2c3d4",
        ts=datetime(2026, 12, 12, 10, 0, tzinfo=timezone.utc),
        original_ts=datetime(2026, 12, 12, 12, 0),
        tz_assumed=True,
        src_ip="192.0.2.20",
        dest_ip="192.0.2.10",
        method="GET",
        uri="/search",
        status=200,
        source_id="SRC-a1b2c3d4",
        tags={"assessment_activity"},
    )
    alert = Alert(
        id="ALT-a1b2c3d4",
        rule_id="R001",
        rule_version="1",
        event_ids=[event.id],
        evidence_ids=[evidence.id],
        severity="high",
    )
    incident = Incident(
        id="INC-a1b2c3d4",
        title="Repeated probing",
        severity="high",
        alert_ids=[alert.id],
    )
    correlation = Correlation(
        id="COR-a1b2c3d4",
        finding_id=finding.id,
        event_ids=[event.id],
        state="confirmed",
        score=90,
        score_breakdown=CorrelationScore(
            time=20,
            indicators=25,
            pattern=25,
            independent_sources=20,
            penalty=0,
        ),
        known=["source IP matched"],
        unknown=["data access result"],
        not_proven=["successful exploitation"],
        evidence_ids=[evidence.id],
        analyst_approved=True,
        direct_indicator=True,
    )
    run = AgentRun(
        id="RUN-a1b2c3d4",
        agent_name="reporter",
        status="completed",
        input_ref=finding.id,
    )
    audit = AuditLog(
        id="AUD-a1b2c3d4",
        action="correlation_approved",
        actor="analyst",
        entity_id=correlation.id,
    )

    assert (project.name, asset.in_scope, finding.kind, event.tz_assumed) == (
        "Assessment",
        True,
        "vulnerability",
        True,
    )
    assert alert.evidence_ids == [evidence.id]
    assert incident.alert_ids == [alert.id]
    assert correlation.score_breakdown.total == correlation.score
    assert run.status == "completed"
    assert audit.entity_id == correlation.id


def test_asset_rejects_invalid_ip_address() -> None:
    with pytest.raises(ValidationError):
        Asset(
            id="AST-1",
            project_id="PRJ-1",
            name="Host",
            type="host",
            ips=["not-an-ip"],
            criticality="medium",
        )


def test_alert_and_correlation_require_evidence() -> None:
    with pytest.raises(ValidationError):
        Alert(
            id="ALT-1",
            rule_id="R001",
            rule_version="1",
            event_ids=["EVT-1"],
            evidence_ids=[],
            severity="medium",
        )

    with pytest.raises(ValidationError):
        Correlation(
            id="COR-1",
            finding_id="FND-1",
            state="potentially_related",
            score=35,
            score_breakdown=CorrelationScore(
                time=10,
                indicators=10,
                pattern=10,
                independent_sources=5,
                penalty=0,
            ),
            evidence_ids=[],
        )


def test_finding_rejects_unknown_enum_value() -> None:
    with pytest.raises(ValidationError):
        Finding(
            id="FND-1",
            asset_id="AST-1",
            title="Unknown kind",
            kind="issue",
            source="import",
            severity="high",
            base_score=7.0,
            evidence_ids=["EVD-1"],
            dedup_key="c" * 64,
        )


def test_security_event_rejects_naive_original_timestamp_without_flag() -> None:
    with pytest.raises(ValidationError, match="naive original_ts requires tz_assumed=True"):
        SecurityEvent(
            id="EVT-1",
            ts=datetime(2026, 12, 12, 10, 0, tzinfo=timezone.utc),
            original_ts=datetime(2026, 12, 12, 10, 0),
            source_id="SRC-1",
        )


def test_security_event_rejects_naive_normalized_timestamp() -> None:
    with pytest.raises(ValidationError, match="timestamp must include a timezone"):
        SecurityEvent(
            id="EVT-1",
            ts=datetime(2026, 12, 12, 10, 0),
            tz_assumed=True,
            source_id="SRC-1",
        )
