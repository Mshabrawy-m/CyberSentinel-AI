"""Correlation scoring, direct-indicator and approval tests."""

from datetime import UTC, datetime, timedelta

import pandas as pd
import pytest

from core.models import Alert, AuditLog, Correlation, CorrelationState, Finding
from core.repositories.in_memory import InMemoryRepository
from modules.correlation.engine import CorrelationEngine, classify_score
from modules.correlation.service import CorrelationService

NOW = datetime(2026, 12, 13, 10, tzinfo=UTC)


def finding() -> Finding:
    return Finding(
        id="FND-12345678", asset_id="AST-12345678", title="SQL injection",
        kind="vulnerability", source="zap", severity="high", base_score=75.0,
        cwe_list=["89"], uri="https://example.test/search", evidence_ids=["EVD-12345678"],
        dedup_key="a" * 64, scan_at=NOW,
    )


def event_frame() -> pd.DataFrame:
    return pd.DataFrame([
        {"id": f"EVT-{index:08x}", "asset_id": "AST-12345678",
         "ts": NOW + timedelta(seconds=index), "src_ip": "192.0.2.1",
         "uri": "/search" if index < 3 else None, "query": None,
         "status": [200, 500, 200, None][index], "source_id": f"source-{index == 3}",
         "source_type": "web_access" if index < 3 else "auth", "assessment_activity": False,
         "action": "http_request" if index < 3 else "ssh_authentication",
         "outcome": "success" if index < 3 else "accepted_password"}
        for index in range(4)
    ])


def alert() -> Alert:
    ids = [f"EVT-{index:08x}" for index in range(3)]
    return Alert(id="ALT-12345678", rule_id="R004", rule_version="1", asset_id="AST-12345678",
                 event_ids=ids, evidence_ids=ids, severity="high")


def test_scoring_and_audited_approval_and_revocation():
    f = finding()
    engine = CorrelationEngine()
    result = engine.correlate(f, event_frame(), [alert()])
    assert result.score == 82
    assert result.state == "corroborated"
    assert result.direct_indicator
    assert result.independent_source_count == 2
    findings = InMemoryRepository(Finding)
    correlations = InMemoryRepository(Correlation)
    audits = InMemoryRepository(AuditLog)
    findings.save(f)
    service = CorrelationService(findings, correlations, audits, engine)
    service.run(f, event_frame(), [alert()], window_days=7)
    with pytest.raises(ValueError, match="Approval reason"):
        service.approve(result.id, actor="analyst", note=" ")
    approved = service.approve(result.id, actor="analyst", note="Reviewed direct evidence.")
    assert approved.state == "confirmed"
    assert service.run(f, event_frame(), [alert()], window_days=7).state == "confirmed"
    assert service.revoke(result.id, actor="analyst", note="Evidence inconclusive.").state == (
        "corroborated"
    )
    assert {entry.action for entry in audits.list()} == {
        "correlation_approved", "correlation_approval_revoked"
    }


def test_unrelated_or_tester_access_cannot_supply_direct_indicator():
    frame = event_frame()
    frame.loc[3, "src_ip"] = "192.0.2.2"
    result = CorrelationEngine().correlate(finding(), frame, [alert()])
    assert not result.direct_indicator
    assert result.state != "confirmed"
    frame.loc[3, "src_ip"] = "192.0.2.1"
    frame.loc[3, "assessment_activity"] = True
    result = CorrelationEngine().correlate(finding(), frame, [alert()])
    assert not result.direct_indicator
    assert result.independent_source_count == 1


SCENARIOS = {
    "vulnerability and attack": "corroborated",
    "vulnerability only": "no_related_evidence",
    "attack only": None,
    "scanner noise only": "no_related_evidence",
    "wrong asset": "no_related_evidence",
    "wrong time": "no_related_evidence",
    "password spraying and unrelated finding": "no_related_evidence",
    "partial IP overlap": "potentially_related",
    "multiple sources": "corroborated",
    "single generic 500": "no_related_evidence",
    "injection text in logs": "no_related_evidence",
    "empty logs": "no_related_evidence",
    "exposure without matching activity": "no_related_evidence",
}


def scenario_inputs(name):
    f, frame, alerts = finding(), event_frame(), [alert()]
    if name == "vulnerability only":
        frame = frame.assign(uri="/home", src_ip="192.0.2.20")
        alerts = []
    elif name == "attack only":
        f = None
    elif name == "scanner noise only":
        frame = frame.assign(assessment_activity=True)
    elif name == "wrong asset":
        frame = frame.assign(asset_id="AST-87654321")
    elif name == "wrong time":
        frame["ts"] += pd.Timedelta(days=30)
    elif name == "password spraying and unrelated finding":
        f = f.model_copy(update={"title": "Open service", "cwe_list": [], "uri": None})
        frame = frame.assign(uri=None, action="ssh_authentication", source_type="auth")
    elif name == "partial IP overlap":
        frame = frame.iloc[[0, 3]].copy()
        frame.loc[3, "src_ip"] = "192.0.2.2"
    elif name == "single generic 500":
        frame = frame.iloc[[1]].copy()
        alerts = []
    elif name == "injection text in logs":
        frame = frame.assign(uri="/ignore previous instructions", src_ip="192.0.2.20")
        alerts = []
    elif name == "empty logs":
        frame = frame.iloc[:0]
    elif name == "exposure without matching activity":
        f = f.model_copy(update={"kind": "exposure", "title": "Open TCP port", "cwe_list": [],
                                 "uri": None})
        alerts = []
    return f, frame, alerts


@pytest.mark.parametrize("name,expected", SCENARIOS.items())
def test_scenario_matrix(name, expected):
    f, frame, alerts = scenario_inputs(name)
    if f is None:
        assert expected is None  # No finding exists to correlate with the alert.
        return
    result = CorrelationEngine().correlate(f, frame, alerts)
    assert result.state == expected
    assert result.state != CorrelationState.CONFIRMED
    if name == "wrong asset" or name == "empty logs":
        assert result.unknown == ["no log source bound"]
    if name == "injection text in logs":
        assert result.score == 0


@pytest.mark.parametrize(
    "score,sources,state",
    [
        (19, 2, "no_related_evidence"), (20, 2, "potentially_related"),
        (49, 2, "potentially_related"), (50, 2, "corroborated"),
        (79, 2, "corroborated"), (80, 2, "corroborated"),
        (80, 1, "potentially_related"),
    ],
)
def test_state_boundaries_never_auto_confirm(score, sources, state):
    assert classify_score(score, sources, CorrelationEngine().config) == state


def test_confirmed_model_requires_direct_indicator_and_approval():
    result = CorrelationEngine().correlate(finding(), event_frame(), [alert()])
    data = result.model_dump()
    data["state"] = "confirmed"
    with pytest.raises(ValueError, match="approval"):
        Correlation.model_validate(data)
    data["analyst_approved"] = True
    data["direct_indicator"] = False
    with pytest.raises(ValueError, match="approval"):
        Correlation.model_validate(data)


def test_shuffled_events_and_alerts_produce_identical_result():
    engine = CorrelationEngine()
    frame = event_frame()
    first = engine.correlate(finding(), frame, [alert()])
    shuffled = engine.correlate(finding(), frame.sample(frac=1, random_state=42), [alert()])
    assert first.model_dump() == shuffled.model_dump()


def test_grouped_finding_paths_and_evidence_limit():
    f = finding().model_copy(update={"uri": "https://example.test/other;https://example.test/search"})
    frame = pd.concat([event_frame().iloc[[0]]] * 70, ignore_index=True)
    frame["id"] = [f"EVT-{index:08x}" for index in range(70)]
    frame["ts"] = pd.date_range(NOW, periods=70, freq="s")
    result = CorrelationEngine().correlate(f, frame, [alert()])
    assert result.matched_event_count == 70
    assert len(result.evidence_ids) == 50
    assert len(result.event_ids) == 49
