"""Correlation scoring, direct-indicator and approval tests."""

from datetime import UTC, datetime, timedelta

import pandas as pd
import pytest

from core.models import Alert, AuditLog, Correlation, Finding
from core.repositories.in_memory import InMemoryRepository
from modules.correlation.engine import CorrelationEngine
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
