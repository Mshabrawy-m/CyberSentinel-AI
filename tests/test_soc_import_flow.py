"""AppTest mapped log import flow with preview-before-confirm."""

from streamlit.testing.v1 import AppTest

from core.models import Asset, Project


def test_soc_csv_mapping_previews_before_confirmed_event_store_write():
    app = AppTest.from_file("../app.py").run(timeout=10)
    app.switch_page("ui/pages/projects.py").run(timeout=10)
    project_repo = app.session_state["core.repository.core.models.entities.Project"]
    asset_repo = app.session_state["core.repository.core.models.entities.Asset"]
    project_repo.save(Project(id="PRJ-socflow", name="SOC flow"))
    asset_repo.save(
        Asset(
            id="AST-socflow",
            project_id="PRJ-socflow",
            name="Flow app",
            type="web",
            criticality="medium",
        )
    )
    app.switch_page("ui/pages/soc_logs.py").run(timeout=10)
    raw = b"time,client,route,verb\n2026-12-14T10:00:00Z,192.0.2.5,/login,GET\n"
    app.file_uploader(key="soc-upload").upload("events.csv", raw).run(timeout=10)
    mapping = {"ts": "time", "src_ip": "client", "uri": "route", "method": "verb"}
    for field, column in mapping.items():
        app.selectbox(key=f"soc-map-{field}").select(column)
    app.run(timeout=10)
    app.button(key="soc-parse").click().run(timeout=10)
    assert not app.exception
    assert len(app.dataframe[0].value) == 1
    event_repo = app.session_state["core.repository.core.models.entities.SecurityEvent"]
    assert not event_repo.list()

    app.checkbox(key="soc-confirm-asset").check().run(timeout=10)
    app.button(key="soc-confirm-import").click().run(timeout=10)
    assert not app.exception
    assert len(event_repo.list()) == 1
    assert event_repo.list()[0].asset_id == "AST-socflow"
