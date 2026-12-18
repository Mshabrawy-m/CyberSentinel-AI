"""Review the demo's asset-bound correlation in the Streamlit page."""

from streamlit.testing.v1 import AppTest


def test_demo_correlation_review_page():
    app = AppTest.from_file("../app.py").run(timeout=10)
    app.switch_page("ui/pages/projects.py").run(timeout=10)
    next(button for button in app.button if button.label == "Load demo dataset").click().run(
        timeout=10
    )
    app.switch_page("ui/pages/detections.py").run(timeout=10)
    next(button for button in app.button if button.label == "Run detection").click().run(
        timeout=10
    )
    app.switch_page("ui/pages/red_to_blue.py").run(timeout=10)
    assert not app.exception, [item.message for item in app.exception]
    app.button(key="run-correlation").click().run(timeout=20)
    assert not app.exception, [item.message for item in app.exception]
    findings = app.session_state["core.repository.core.models.entities.Finding"].list()
    sql_finding = next(item for item in findings if "injection" in item.title.lower())
    results = app.session_state["core.repository.core.models.entities.Correlation"].list()
    result = next(item for item in results if item.finding_id == sql_finding.id)
    assert result.score >= 20
    assert result.matched_event_count > 0
    app.selectbox(key="correlation-finding").select(sql_finding.id).run(timeout=10)
    assert not app.exception, [item.message for item in app.exception]
    assert any(item.value == "Deterministic · correlation v1" for item in app.caption)
    assert any(item.value == "Known" for item in app.subheader)
    assert any(item.value == "Not proven" for item in app.subheader)
