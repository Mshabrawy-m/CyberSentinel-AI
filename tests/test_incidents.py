"""Incident lifecycle, timeline ordering, and end-to-end analyst workflow."""

from datetime import UTC, datetime, timedelta

import pytest
from streamlit.testing.v1 import AppTest

from core.models import Alert, AuditLog, Finding, Incident, IncidentStatus, SecurityEvent
from core.repositories.in_memory import InMemoryRepository
from modules.incidents import IncidentService


def _service():
    incidents = InMemoryRepository(Incident)
    alerts = InMemoryRepository(Alert)
    events = InMemoryRepository(SecurityEvent)
    audit = InMemoryRepository(AuditLog)
    alert = Alert(
        id="ALT-incident01", rule_id="R001", rule_version="1", asset_id="AST-one",
        src_ip="203.0.113.10", event_ids=["EV-one", "EV-two"],
        evidence_ids=["EV-one", "EV-two"], severity="high", total_count=2,
        window_start=datetime(2026, 1, 1, 0, 0, tzinfo=UTC),
        window_end=datetime(2026, 1, 1, 0, 1, tzinfo=UTC),
    )
    alerts.save(alert)
    for event_id, minute in (("EV-two", 1), ("EV-one", 0)):
        events.save(
            SecurityEvent(
                id=event_id, ts=datetime(2026, 1, 1, 0, minute, tzinfo=UTC),
                source_id="SRC-one", src_ip="203.0.113.10", asset_id="AST-one",
                method="GET", uri=f"/event/{event_id}",
            )
        )
    return IncidentService(
        incidents, alerts, events, InMemoryRepository(Finding), audit
    ), incidents, alerts, events, audit


def test_incident_transitions_are_explicit_and_audited():
    service, incidents, _, _, audit = _service()
    incident = service.create_from_alerts(
        ["ALT-incident01"], title="Review incident", actor="analyst"
    )
    assert service.allowed_statuses(incident) == [IncidentStatus.INVESTIGATING]
    with pytest.raises(ValueError, match="not allowed"):
        service.transition(
            incident.id, IncidentStatus.CONTAINED, actor="analyst", note="skip"
        )
    incident = service.transition(
        incident.id, IncidentStatus.INVESTIGATING, actor="analyst", note="Review started"
    )
    incident = service.transition(
        incident.id, IncidentStatus.CONTAINED, actor="analyst", note="Host isolated"
    )
    incident = service.transition(
        incident.id, IncidentStatus.FALSE_POSITIVE, actor="analyst", note="Evidence reviewed"
    )
    assert incidents.get(incident.id).status == IncidentStatus.FALSE_POSITIVE
    assert [entry.action for entry in audit.list()] == [
        "incident_created", "incident_status_changed", "incident_status_changed",
        "incident_status_changed",
    ]


def test_incident_timeline_is_deterministic_and_utc_ordered():
    service, _, _, _, _ = _service()
    incident = service.create_from_alerts(
        ["ALT-incident01"], title="Timeline", actor="analyst"
    )
    first = service.timeline(incident.id)
    second = service.timeline(incident.id)
    assert [(entry.timestamp, entry.kind, entry.record_id) for entry in first] == [
        (entry.timestamp, entry.kind, entry.record_id) for entry in second
    ]
    assert [entry.record_id for entry in first] == ["ALT-incident01", "EV-one", "EV-two"]
    assert all(entry.timestamp.utcoffset() == timedelta(0) for entry in first)


def test_demo_detection_group_incident_note_and_audit_flow():
    app = AppTest.from_file("../app.py").run(timeout=10)
    app.switch_page("ui/pages/projects.py").run(timeout=10)
    next(button for button in app.button if button.label == "Load demo dataset").click().run(
        timeout=10
    )
    app.switch_page("ui/pages/detections.py").run(timeout=10)
    next(button for button in app.button if button.label == "Run detection").click().run(
        timeout=15
    )
    app.switch_page("ui/pages/incidents.py").run(timeout=10)
    assert any(item.label == "Alert group" for item in app.selectbox)
    app.text_input(key="incident-create-title").set_value("Demo response incident")
    (
        next(button for button in app.form_submit_button if button.label == "Create incident")
        .click()
        .run(timeout=10)
    )
    assert not app.exception, [exception.message for exception in app.exception]
    incidents = app.session_state["core.repository.core.models.entities.Incident"]
    incident = incidents.list()[0]
    app.text_area(key=f"incident-note-body-{incident.id}").set_value(
        "Reviewed demo events. <script> stays text."
    )
    (
        next(button for button in app.form_submit_button if button.label == "Add analyst note")
        .click()
        .run(timeout=10)
    )
    assert incidents.get(incident.id).notes[0].body == "Reviewed demo events. <script> stays text."
    audit = app.session_state["core.repository.core.models.entities.AuditLog"]
    assert any(entry.action == "incident_created" for entry in audit.list())
    assert any(entry.action == "incident_note_added" for entry in audit.list())
