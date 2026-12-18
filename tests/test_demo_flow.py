"""Exercise the primary demo workflow across Streamlit pages and services."""

import json
from datetime import timedelta
from pathlib import Path
from unittest.mock import patch
from urllib.parse import urlsplit

from streamlit.testing.v1 import AppTest

from core.bundle import BundleRepositories, ProjectBundleService
from core.models import (
    AgentRun,
    Alert,
    Asset,
    AuditLog,
    Correlation,
    Finding,
    Incident,
    Project,
    SecurityEvent,
)
from core.redaction import Redactor
from core.repositories.in_memory import InMemoryRepository
from integrations.llm import AIClient, FakeProvider
from modules.alerts import group_alerts


def _repository_key(model):
    return f"core.repository.{model.__module__}.{model.__qualname__}"


def _repository(app, model):
    return app.session_state[_repository_key(model)]


def _seed_direct_correlation_evidence(app, finding):
    event_repo = _repository(app, SecurityEvent)
    timestamp = finding.scan_at
    event_ids = [f"EVT-{index + 1:08x}" for index in range(3)]
    for index, event_id in enumerate(event_ids):
        event_repo.save(
            SecurityEvent(
                id=event_id,
                project_id=_repository(app, Project).list()[0].id,
                asset_id=finding.asset_id,
                ts=timestamp + timedelta(seconds=index),
                src_ip="192.0.2.10",
                uri=urlsplit(finding.uri).path,
                status=200,
                action="http_request",
                source_id=f"flow-web-{index}",
                source_type="web_access",
            )
        )
    event_repo.save(
        SecurityEvent(
            id="EVT-00000004",
            project_id=_repository(app, Project).list()[0].id,
            asset_id=finding.asset_id,
            ts=timestamp + timedelta(seconds=5),
            src_ip="192.0.2.10",
            action="data_access",
            outcome="success",
            source_id="flow-auth",
            source_type="auth",
        )
    )
    event_repo.save(
        SecurityEvent(
            id="EVT-00000005",
            project_id=_repository(app, Project).list()[0].id,
            asset_id=finding.asset_id,
            ts=timestamp + timedelta(seconds=6),
            src_ip="192.0.2.10",
            action="connection",
            outcome="allowed",
            source_id="flow-firewall",
            source_type="firewall",
        )
    )
    _repository(app, Alert).save(
        Alert(
            id="ALT-00000001",
            rule_id="R004",
            rule_version="1",
            asset_id=finding.asset_id,
            src_ip="192.0.2.10",
            event_ids=event_ids,
            evidence_ids=event_ids,
            severity="high",
            total_count=3,
            window_start=timestamp,
            window_end=timestamp + timedelta(seconds=2),
        )
    )


def test_demo_flow_detection_incident_correlation_agent_report_and_bundle():
    app = AppTest.from_file(str(Path(__file__).parents[1] / "app.py")).run(timeout=10)
    app.switch_page("ui/pages/projects.py").run(timeout=10)
    next(button for button in app.button if button.label == "Load demo dataset").click().run(
        timeout=15
    )
    project = _repository(app, Project).list()[0]

    app.switch_page("ui/pages/detections.py").run(timeout=10)
    next(button for button in app.button if button.label == "Run detection").click().run(
        timeout=15
    )
    assert not app.exception
    assert _repository(app, Alert).list()

    app.switch_page("ui/pages/alerts.py").run(timeout=10)
    assert not app.exception
    assert group_alerts(_repository(app, Alert).list())

    app.switch_page("ui/pages/incidents.py").run(timeout=10)
    app.text_input(key="incident-create-title").set_value("Synthetic workflow review")
    next(button for button in app.button if button.label == "Create incident").click().run(
        timeout=10
    )
    assert not app.exception
    assert _repository(app, Incident).list()

    finding = next(
        item
        for item in _repository(app, Finding).list()
        if "CWE-89" in item.cwe_list and item.uri and item.scan_at
    )
    _seed_direct_correlation_evidence(app, finding)
    app.switch_page("ui/pages/red_to_blue.py").run(timeout=10)
    app.selectbox(key="correlation-finding").select(finding.id)
    app.button(key="run-correlation").click().run(timeout=15)
    correlation = next(
        item for item in _repository(app, Correlation).list()
        if item.finding_id == finding.id
    )
    assert correlation.state.value == "corroborated"
    assert correlation.direct_indicator
    app.text_input(key="correlation-reason").set_value("Reviewed synthetic direct evidence.")
    next(button for button in app.button if button.label == "Approve confirmation").click().run(
        timeout=10
    )
    assert next(
        item for item in _repository(app, Correlation).list() if item.id == correlation.id
    ).state.value == "confirmed"
    app.text_input(key="correlation-reason").set_value("Rechecked the synthetic evidence.")
    next(button for button in app.button if button.label == "Revoke approval").click().run(
        timeout=10
    )
    assert next(
        item for item in _repository(app, Correlation).list() if item.id == correlation.id
    ).state.value == "corroborated"

    response = json.dumps(
        {
            "summary": "The imported finding requires review.",
            "likely_impact": "Potential impact is not established by this record.",
            "evidence_ids": [finding.evidence_ids[0]],
            "known": ["A finding was imported."],
            "unknown": ["Whether the issue was exploited."],
            "not_proven": ["Successful exploitation."],
            "recommended_checks": ["Review the affected endpoint."],
            "confidence": 0.6,
        }
    )
    fake_client = AIClient(FakeProvider([response]), Redactor())
    with patch("core.repositories.session.live_ai_client", return_value=fake_client):
        app.secrets["GROQ_API_KEY"] = "test-only-key"
        app.secrets["GROQ_MODEL_MAIN"] = "test-model-main"
        app.secrets["GROQ_MODEL_FAST"] = "test-model-fast"
        app.switch_page("ui/pages/ai_agents.py").run(timeout=10)
        app.checkbox(key="ai.consent").check().run(timeout=10)
        app.selectbox(key="agents-target").select(finding.id)
        app.button(key="agents-run").click().run(timeout=10)
        assert not app.exception
        run = _repository(app, AgentRun).list()[0]
        assert run.status.value == "completed"
        app.switch_page("ui/pages/reports.py").run(timeout=10)
        assert any(
            "No accepted or edited AI section" in item.value for item in app.caption
        )
        app.switch_page("ui/pages/ai_agents.py").run(timeout=10)
        app.text_input(key=f"review-note-{run.id}").set_value("Reviewed the synthetic output.")
        app.button(key=f"accept-{run.id}").click().run(timeout=10)
        app.switch_page("ui/pages/reports.py").run(timeout=10)
        assert any(item.value == "Human-reviewed AI sections" for item in app.subheader)

    source = BundleRepositories(
        projects=_repository(app, Project),
        assets=_repository(app, Asset),
        findings=_repository(app, Finding),
        alerts=_repository(app, Alert),
        incidents=_repository(app, Incident),
        correlations=_repository(app, Correlation),
        agent_runs=_repository(app, AgentRun),
        audit=_repository(app, AuditLog),
        events=_repository(app, SecurityEvent),
    )
    raw_bundle = ProjectBundleService(source).export_bundle(project.id, include_events=True)
    destination_repositories = {
        model: InMemoryRepository(model)
        for model in (
            Project,
            Asset,
            Finding,
            Alert,
            Incident,
            Correlation,
            AgentRun,
            AuditLog,
            SecurityEvent,
        )
    }
    imported = ProjectBundleService(
        BundleRepositories(
            projects=destination_repositories[Project],
            assets=destination_repositories[Asset],
            findings=destination_repositories[Finding],
            alerts=destination_repositories[Alert],
            incidents=destination_repositories[Incident],
            correlations=destination_repositories[Correlation],
            agent_runs=destination_repositories[AgentRun],
            audit=destination_repositories[AuditLog],
            events=destination_repositories[SecurityEvent],
        )
    ).import_bundle(raw_bundle)
    assert imported.project.id == project.id
    assert len(imported.findings) == len(_repository(app, Finding).list())
    assert len(imported.events) == len(_repository(app, SecurityEvent).list())
