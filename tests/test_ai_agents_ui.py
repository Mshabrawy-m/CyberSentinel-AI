import json
from unittest.mock import patch

from streamlit.testing.v1 import AppTest

from core.models import (
    AgentRun,
    Asset,
    AuditLog,
    Evidence,
    Finding,
    Project,
)
from core.redaction import Redactor
from core.repositories.in_memory import InMemoryRepository
from integrations.llm import AIClient, FakeProvider


def _session_repo_key(model):
    return f"core.repository.{model.__module__}.{model.__qualname__}"


def _put_records(app, model, records):
    repository = InMemoryRepository(model)
    for record in records:
        repository.save(record)
    app.session_state[_session_repo_key(model)] = repository


def _fake_result():
    return json.dumps({
        "summary": "The imported finding requires review.",
        "likely_impact": "Potential impact is not established by this record.",
        "evidence_ids": ["EVD-12345678"],
        "known": ["A finding was imported."],
        "unknown": ["Whether the issue was exploited."],
        "not_proven": ["Successful exploitation."],
        "recommended_checks": ["Review the affected endpoint."],
        "confidence": 0.6,
    })


def test_ai_agents_requires_consent_then_runs_and_audits_acceptance():
    project = Project(id="PRJ-12345678", name="Analyst test project")
    asset = Asset(
        id="AST-12345678", project_id=project.id, name="Test application",
        type="web", criticality="medium", in_scope=True, authorization_note="Test fixture",
    )
    finding = Finding(
        id="FND-12345678", asset_id=asset.id, title="Test finding",
        description="Observed user=alice", kind="vulnerability", source="zap",
        severity="high", base_score=75, evidence_ids=["EVD-12345678"],
        dedup_key="a" * 64,
    )
    evidence = Evidence(
        id="EVD-12345678", source_file="test_fixture.json", content_hash="b" * 64,
        locator="record 1", excerpt="Observed user=alice at 192.0.2.10",
    )
    fake_client = AIClient(FakeProvider([_fake_result()]), Redactor())

    with patch("core.repositories.session.live_ai_client", return_value=fake_client):
        app = AppTest.from_file("../app.py").run(timeout=10)
        app.secrets["GROQ_API_KEY"] = "test-only-key"
        app.secrets["GROQ_MODEL_MAIN"] = "test-model-main"
        app.secrets["GROQ_MODEL_FAST"] = "test-model-fast"
        _put_records(app, Project, [project])
        _put_records(app, Asset, [asset])
        _put_records(app, Finding, [finding])
        _put_records(app, Evidence, [evidence])
        app.switch_page("ui/pages/ai_agents.py").run(timeout=10)

        assert not app.exception
        run_button = app.button(key="agents-run")
        assert run_button.disabled
        app.checkbox(key="ai.consent").check().run(timeout=10)
        assert not app.exception
        assert not app.button(key="agents-run").disabled
        app.button(key="agents-run").click().run(timeout=10)
        assert not app.exception

        run = app.session_state[_session_repo_key(AgentRun)].list()[0]
        assert run.status.value == "completed"
        assert run.review_status.value == "pending"
        assert "alice" not in run.output
        assert any(
            "AI-generated" in item.value and "needs review" in item.value
            for item in app.markdown
        )

        app.text_input(key=f"reviewer-{run.id}").set_value("analyst-1")
        app.text_input(key=f"review-note-{run.id}").set_value("Verified the citation.")
        app.button(key=f"accept-{run.id}").click().run(timeout=10)
        assert not app.exception
        reviewed = app.session_state[_session_repo_key(AgentRun)].get(run.id)
        assert reviewed.review_status.value == "accepted"
        audit = next(
            item for item in app.session_state[_session_repo_key(AuditLog)].list()
            if item.action == "agent_review_accepted"
        )
        assert audit.actor == "analyst-1"
        assert audit.action == "agent_review_accepted"
        assert audit.timestamp == reviewed.reviewed_at
        assert audit.details["note"] == "Verified the citation."
