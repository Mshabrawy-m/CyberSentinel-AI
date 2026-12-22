"""AppTest smoke flow for the detections page."""

from streamlit.testing.v1 import AppTest


def test_demo_events_run_detection_and_triage_alert_with_audit(monkeypatch):
    cleanup_calls = []
    app = AppTest.from_file("../app.py").run(timeout=10)
    app.switch_page("ui/pages/projects.py").run(timeout=10)
    next(button for button in app.button if button.label == "Load demo dataset").click().run(
        timeout=10
    )
    assert len(
        app.session_state["core.repository.core.models.entities.SecurityEvent"].list()
    ) >= 3_700
    monkeypatch.setattr(
        "core.memory.release_memory",
        lambda: cleanup_calls.append("release"),
    )
    app.switch_page("ui/pages/detections.py").run(timeout=10)
    next(button for button in app.button if button.label == "Run detection").click().run(
        timeout=10
    )
    assert not app.exception, [exception.message for exception in app.exception]
    assert not app.error
    assert cleanup_calls == ["release"]
    assert any(item.value.startswith("Deterministic · rule R") for item in app.caption)
    assert any(item.label == "Suppressed assessment activity" for item in app.metric)

    app.switch_page("ui/pages/alerts.py").run(timeout=10)
    assert not app.exception
    alerts = app.session_state["core.repository.core.models.entities.Alert"]
    alert = alerts.list()[0]
    app.selectbox(key="alerts-detail-selection").select(alert.id).run(timeout=10)
    status_key = f"alert-triage-status-{alert.id}"
    app.selectbox(key=status_key).select("Triaged")
    app.text_input(key=f"alert-note-{alert.id}").set_value("Reviewed grouped event evidence.")
    next(button for button in app.form_submit_button if button.label == "Save triage").click().run(
        timeout=10
    )
    assert not app.exception, [exception.message for exception in app.exception]
    assert alerts.get(alert.id).status.value == "triaged"
    audits = app.session_state["core.repository.core.models.entities.AuditLog"].list()
    entry = next(item for item in audits if item.action == "alert_status_changed")
    assert entry.entity_id == alert.id
    assert entry.details["to_status"] == "triaged"
