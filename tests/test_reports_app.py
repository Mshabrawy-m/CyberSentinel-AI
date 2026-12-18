"""Reports page generation flow and downloadable artifact presence."""

from pathlib import Path

from streamlit.testing.v1 import AppTest


def test_reports_page_has_an_actionable_empty_state_without_projects():
    app = AppTest.from_file(str(Path(__file__).parents[1] / "app.py")).run(timeout=10)
    app.switch_page("ui/pages/reports.py").run(timeout=10)

    assert not app.exception
    assert any("No projects are available" in item.value for item in app.caption)


def test_demo_project_can_generate_report_and_exposes_downloads():
    app = AppTest.from_file(str(Path(__file__).parents[1] / "app.py")).run(timeout=10)
    app.switch_page("ui/pages/projects.py").run(timeout=10)
    next(button for button in app.button if button.label == "Load demo dataset").click().run(
        timeout=15
    )
    app.switch_page("ui/pages/reports.py").run(timeout=15)
    assert not app.exception

    app.button(key="reports-generate").click().run(timeout=30)

    assert not app.exception, [exception.message for exception in app.exception]
    downloads = app.get("download_button")
    labels = {button.label for button in downloads}
    assert "Download PDF" in labels
    assert "Download JSON" in labels
    assert any(label.startswith("Download CSV - ") for label in labels)
