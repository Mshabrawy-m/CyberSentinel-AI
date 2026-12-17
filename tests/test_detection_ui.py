"""AppTest smoke flow for the detections page."""

from streamlit.testing.v1 import AppTest


def test_demo_events_run_detection_and_render_alert_provenance():
    app = AppTest.from_file("../app.py").run(timeout=10)
    app.switch_page("ui/pages/projects.py").run(timeout=10)
    next(button for button in app.button if button.label == "Load demo dataset").click().run(
        timeout=10
    )
    assert len(
        app.session_state["core.repository.core.models.entities.SecurityEvent"].list()
    ) >= 3_700
    app.switch_page("ui/pages/detections.py").run(timeout=10)
    next(button for button in app.button if button.label == "Run detection").click().run(
        timeout=10
    )
    assert not app.exception, [exception.message for exception in app.exception]
    assert not app.error
    assert any(item.value.startswith("Deterministic · rule R") for item in app.caption)
    assert any(item.label == "Suppressed assessment activity" for item in app.metric)
