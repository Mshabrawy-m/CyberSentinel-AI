"""AppTest smoke flow for the detections page."""

from datetime import UTC, datetime

from streamlit.testing.v1 import AppTest

from core.models import SecurityEvent


def test_demo_events_run_detection_and_render_alert_provenance():
    app = AppTest.from_file("../app.py").run(timeout=10)
    app.switch_page("ui/pages/projects.py").run(timeout=10)
    next(button for button in app.button if button.label == "Load demo dataset").click().run(
        timeout=10
    )
    project_repo = app.session_state["core.repository.core.models.entities.Project"]
    project = project_repo.list()[0]
    event_repo = app.session_state["core.repository.core.models.entities.SecurityEvent"]
    event_repo.save(
        SecurityEvent.model_validate(
            {
                "id": "EVT-10000001",
                "project_id": project.id,
                "asset_id": "AST-demo",
                "ts": datetime(2026, 12, 17, tzinfo=UTC),
                "src_ip": "192.0.2.90",
                "ua": "nikto/2.5",
                "source_id": "SRC-demo",
            }
        )
    )
    app.switch_page("ui/pages/detections.py").run(timeout=10)
    next(button for button in app.button if button.label == "Run detection").click().run(
        timeout=10
    )
    assert not app.exception, [exception.message for exception in app.exception]
    assert not app.error
    assert any(item.value.startswith("Deterministic · rule R") for item in app.caption)
    assert any(item.label == "Suppressed assessment activity" for item in app.metric)
