"""Verify that independent Streamlit sessions do not share project data."""

from streamlit.testing.v1 import AppTest

from core.models import Asset, Project


def _repository_key(model):
    return f"core.repository.{model.__module__}.{model.__qualname__}"


def test_demo_data_in_one_session_is_not_visible_in_another():
    first = AppTest.from_file("../app.py").run(timeout=10)
    second = AppTest.from_file("../app.py").run(timeout=10)
    first.switch_page("ui/pages/projects.py").run(timeout=10)
    next(button for button in first.button if button.label == "Load demo dataset").click().run(
        timeout=15
    )
    second.switch_page("ui/pages/projects.py").run(timeout=10)

    first_projects = first.session_state[_repository_key(Project)].list()
    first_assets = first.session_state[_repository_key(Asset)].list()
    second_projects = second.session_state[_repository_key(Project)].list()
    second_assets = second.session_state[_repository_key(Asset)].list()
    assert first_projects
    assert first_assets
    assert not second_projects
    assert not second_assets
