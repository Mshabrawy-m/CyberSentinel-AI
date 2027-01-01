"""AppTest for the Overview empty state."""

from streamlit.testing.v1 import AppTest


def test_overview_empty_state_shows_start_here_and_primary_demo(monkeypatch):
    monkeypatch.setenv("APP_PASSCODE", "")
    at = AppTest.from_file("../app.py", default_timeout=30).run()
    assert not at.exception
    body = " ".join(
        [m.value for m in at.markdown]
        + [c.value for c in at.caption]
        + [b.label for b in at.button]
        + [link.label for link in at.get("page_link")]
    )
    assert "Start here" in body
    assert "1. Create a project" in body
    assert "2. Add an asset" in body
    assert "3. Import a report" in body
    assert "Load demo dataset" in [b.label for b in at.button]
    assert "Create a project" in [link.label for link in at.get("page_link")]
    # Go to expander should not be present on empty state
    assert not any(e.label == "Go to" for e in at.expander)
