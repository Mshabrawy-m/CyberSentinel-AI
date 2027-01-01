"""AppTest mapped log import flow with preview-before-confirm."""

from datetime import datetime
from pathlib import Path

from streamlit.testing.v1 import AppTest

from core.models import Asset, Project

DEMO_AUTH = Path(__file__).parents[1] / "data" / "demo" / "auth.log"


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
            tester_ips=["192.0.2.5"],
        )
    )
    app.switch_page("ui/pages/soc_logs.py").run(timeout=10)
    app.selectbox(key="soc-format").select("CSV").run(timeout=10)
    raw = (
        b"time,client,route,verb\n"
        b"2026-12-14T10:00:00Z,192.0.2.5,/login,GET\n"
        b"bad-time,192.0.2.5,/invalid,GET\n"
    )
    app.file_uploader(key="soc-upload").upload("events.csv", raw).run(timeout=10)
    mapping = {"ts": "time", "src_ip": "client", "uri": "route", "method": "verb"}
    for field, column in mapping.items():
        app.selectbox(key=f"soc-map-{field}").select(column)
    app.run(timeout=10)
    app.button(key="soc-parse").click().run(timeout=10)
    assert not app.exception
    assert len(app.dataframe) == 2
    assert len(app.get("download_button")) == 1
    assert app.dataframe[0].value.iloc[0]["line_number"] == 3
    assert len(app.dataframe[1].value) == 1
    event_repo = app.session_state["core.repository.core.models.entities.SecurityEvent"]
    assert not event_repo.list()

    app.checkbox(key="soc-confirm-asset").check().run(timeout=10)
    app.button(key="soc-confirm-import").click().run(timeout=10)
    assert not app.exception
    assert len(event_repo.list()) == 1
    assert event_repo.list()[0].asset_id == "AST-socflow"
    assert "assessment_activity" in event_repo.list()[0].tags
    assert any(
        metric.label == "Assessment activity" and metric.value == "1" for metric in app.metric
    )


def test_soc_auth_log_asks_for_year_and_previews_parsed_ssh_events():
    app = AppTest.from_file("../app.py").run(timeout=10)
    app.switch_page("ui/pages/projects.py").run(timeout=10)
    app.session_state["core.repository.core.models.entities.Project"].save(
        Project(id="PRJ-authflow", name="Auth flow")
    )
    app.session_state["core.repository.core.models.entities.Asset"].save(
        Asset(
            id="AST-authflow",
            project_id="PRJ-authflow",
            name="Auth host",
            type="host",
            criticality="medium",
        )
    )
    app.switch_page("ui/pages/soc_logs.py").run(timeout=10)
    app.selectbox(key="soc-format").select("Linux auth.log").run(timeout=10)
    app.file_uploader(key="soc-upload").upload("auth.log", DEMO_AUTH.read_bytes()).run(timeout=10)
    assert app.number_input(key="soc-auth-year").value == datetime.now().year
    app.button(key="soc-parse").click().run(timeout=10)
    assert not app.exception
    assert len(app.dataframe[0].value) == 100  # Preview intentionally caps rendered rows.
    assert any(metric.label == "Events" and metric.value == "559" for metric in app.metric)
    assert not app.session_state["core.repository.core.models.entities.SecurityEvent"].list()




def test_soc_clf_is_bound_to_asset_and_requires_confirmation():
    app = AppTest.from_file("../app.py").run(timeout=10)
    app.switch_page("ui/pages/projects.py").run(timeout=10)
    app.session_state["core.repository.core.models.entities.Project"].save(
        Project(id="PRJ-clfflow", name="CLF flow"))
    app.session_state["core.repository.core.models.entities.Asset"].save(
        Asset(
            id="AST-clfflow",
            project_id="PRJ-clfflow",
            name="Web host",
            type="web",
            criticality="medium",
        )
    )
    app.switch_page("ui/pages/soc_logs.py").run(timeout=10)
    app.selectbox(key="soc-format").select("Apache/Nginx Combined Log Format").run(timeout=10)
    raw = b'192.0.2.5 - - [14/Dec/2026:10:00:00 +0000] "GET / HTTP/1.1" 200 12 "-" "test"'
    app.file_uploader(key="soc-upload").upload("access.log", raw).run(timeout=10)
    app.button(key="soc-parse").click().run(timeout=10)
    assert not app.exception
    event_repo = app.session_state["core.repository.core.models.entities.SecurityEvent"]
    assert len(app.dataframe[0].value) == 1
    assert not event_repo.list()
    app.checkbox(key="soc-confirm-asset").check().run(timeout=10)
    app.button(key="soc-confirm-import").click().run(timeout=10)
    assert not app.exception
    assert event_repo.list()[0].asset_id == "AST-clfflow"
