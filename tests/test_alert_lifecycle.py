"""Transition validation and audit coverage for alert triage."""

import pytest

from core.models import Alert, AlertStatus, AuditLog, Severity
from core.repositories.in_memory import InMemoryRepository
from modules.alerts.lifecycle import ALLOWED_TRANSITIONS, AlertLifecycleService


def _alert() -> Alert:
    return Alert(
        id="ALT-00000001",
        rule_id="R004",
        rule_version="1",
        asset_id="AST-00000001",
        src_ip="192.0.2.10",
        event_ids=["EVT-00000001"],
        evidence_ids=["EVT-00000001"],
        severity=Severity.MEDIUM,
    )


def test_transition_table_is_explicit_and_audits_each_change():
    alerts = InMemoryRepository(Alert)
    audits = InMemoryRepository(AuditLog)
    alerts.save(_alert())
    service = AlertLifecycleService(alerts, audits)

    triaged = service.transition(
        "ALT-00000001", AlertStatus.TRIAGED, actor="analyst-a", note="Reviewed evidence."
    )
    escalated = service.transition(
        triaged.id, AlertStatus.ESCALATED, actor="analyst-a", note="Needs incident response."
    )
    closed = service.transition(
        escalated.id, AlertStatus.CLOSED, actor="analyst-a", note="Response completed."
    )

    assert closed.status == AlertStatus.CLOSED
    assert [entry.action for entry in audits.list()] == ["alert_status_changed"] * 3
    assert len(ALLOWED_TRANSITIONS[AlertStatus.NEW]) == 1


def test_invalid_transition_and_false_positive_without_reason_are_rejected():
    alerts = InMemoryRepository(Alert)
    audits = InMemoryRepository(AuditLog)
    alerts.save(_alert())
    service = AlertLifecycleService(alerts, audits)
    with pytest.raises(ValueError, match="not allowed"):
        service.transition(
            "ALT-00000001", AlertStatus.CLOSED, actor="analyst", note="Close."
        )
    service.transition("ALT-00000001", AlertStatus.TRIAGED, actor="analyst", note="Review.")
    with pytest.raises(ValueError, match="reason is required"):
        service.transition(
            "ALT-00000001", AlertStatus.FALSE_POSITIVE, actor="analyst", note="Mark FP."
        )
    assert len(audits.list()) == 1


def test_analyst_severity_override_requires_reason_and_is_audited():
    alerts = InMemoryRepository(Alert)
    audits = InMemoryRepository(AuditLog)
    alerts.save(_alert())
    service = AlertLifecycleService(alerts, audits)
    with pytest.raises(ValueError, match="reason is required"):
        service.override_severity("ALT-00000001", Severity.HIGH, actor="analyst", reason=" ")
    changed = service.override_severity(
        "ALT-00000001", Severity.HIGH, actor="analyst", reason="Confirmed business impact."
    )
    assert changed.severity == Severity.HIGH
    assert audits.list()[0].action == "alert_severity_overridden"
    assert audits.list()[0].details["reason"] == "Confirmed business impact."
