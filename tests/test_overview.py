"""Exact project dashboard counts and evidence readiness."""

from datetime import UTC, datetime, timedelta

from streamlit.testing.v1 import AppTest

from core.models import (
    Alert,
    Asset,
    AuditLog,
    Correlation,
    CorrelationScore,
    Finding,
    ImportHistory,
    Incident,
    Project,
    SecurityEvent,
)
from core.repositories.in_memory import InMemoryRepository
from modules.overview import build_overview


def repositories():
    return {
        model: InMemoryRepository(model)
        for model in (
            Project,
            Asset,
            Finding,
            SecurityEvent,
            Alert,
            Incident,
            Correlation,
            AuditLog,
            ImportHistory,
        )
    }


def test_overview_counts_only_project_records_and_reports_source_blind_spots():
    repos = repositories()
    project = Project(id="PRJ-overview1", name="Overview project")
    asset = Asset(
        id="AST-overview1",
        project_id=project.id,
        name="Web app",
        type="web",
        criticality="high",
        in_scope=True,
        authorization_note="Approved fixture",
    )
    finding = Finding(
        id="FND-overview1",
        asset_id=asset.id,
        title="SQL injection",
        kind="vulnerability",
        source="zap",
        severity="high",
        base_score=75,
        cwe_list=["89"],
        evidence_ids=["EVD-overview1"],
        dedup_key="a" * 64,
    )
    event = SecurityEvent(
        id="EVT-overview1",
        project_id=project.id,
        asset_id=asset.id,
        ts=datetime(2026, 12, 18, tzinfo=UTC),
        source_id="SRC-overview1",
        source_type="auth",
    )
    alert = Alert(
        id="ALT-overview1",
        rule_id="R004",
        rule_version="1",
        asset_id=asset.id,
        event_ids=[event.id],
        evidence_ids=["EVD-overview1"],
        severity="high",
    )
    incident = Incident(
        id="INC-overview1",
        title="SQL alert review",
        severity="high",
        alert_ids=[alert.id],
        asset_id=asset.id,
        finding_ids=[finding.id],
    )
    correlation = Correlation(
        id="COR-overview1",
        finding_id=finding.id,
        state="corroborated",
        score=60,
        score_breakdown=CorrelationScore(
            time=10,
            indicators=15,
            pattern=15,
            independent_sources=20,
            penalty=0,
        ),
        evidence_ids=["EVD-overview1"],
    )
    repos[Project].save(project)
    repos[Asset].save(asset)
    repos[Finding].save(finding)
    repos[SecurityEvent].save(event)
    repos[Alert].save(alert)
    repos[Incident].save(incident)
    repos[Correlation].save(correlation)
    repos[ImportHistory].save(
        ImportHistory(
            id="IMP-overview1",
            project_id=project.id,
            file_name="report.json",
            file_type="zap_json",
            size_bytes=1,
            sha256="b" * 64,
            record_count=1,
            status="ok",
        )
    )
    for index in range(12):
        repos[AuditLog].save(
            AuditLog(
                id=f"AUD-overview{index:02}",
                action="finding_reviewed",
                actor="analyst",
                timestamp=datetime(2026, 12, 18, tzinfo=UTC) + timedelta(minutes=index),
                entity_id=finding.id,
            )
        )

    snapshot = build_overview(
        project.id,
        projects=repos[Project],
        assets=repos[Asset],
        findings=repos[Finding],
        events=repos[SecurityEvent],
        alerts=repos[Alert],
        incidents=repos[Incident],
        correlations=repos[Correlation],
        audit=repos[AuditLog],
        import_history=repos[ImportHistory],
    )

    assert snapshot is not None
    assert (len(snapshot.assets), len(snapshot.findings), snapshot.event_count) == (1, 1, 1)
    assert (len(snapshot.alerts), len(snapshot.incidents), len(snapshot.correlations)) == (1, 1, 1)
    assert len(snapshot.recent_audit) == 10
    assert snapshot.recent_audit[0].id == "AUD-overview11"
    assert snapshot.recent_audit[-1].id == "AUD-overview02"
    assert any("no web access log source" in spot for spot in snapshot.blind_spots)
    readiness = {item.name: item.status for item in snapshot.readiness}
    assert readiness["Pentest reports"] == "Imported"
    assert readiness["SOC logs"] == "Imported"
    assert readiness["Detection run"] == "Alerts recorded"


def test_overview_returns_none_for_unknown_project():
    repos = repositories()
    assert build_overview(
        "PRJ-missing",
        projects=repos[Project],
        assets=repos[Asset],
        findings=repos[Finding],
        events=repos[SecurityEvent],
        alerts=repos[Alert],
        incidents=repos[Incident],
        correlations=repos[Correlation],
        audit=repos[AuditLog],
        import_history=repos[ImportHistory],
    ) is None


def test_overview_kpis_match_demo_repositories_after_detection():
    app = AppTest.from_file("../app.py").run(timeout=10)
    app.switch_page("ui/pages/projects.py").run(timeout=10)
    next(button for button in app.button if button.label == "Load demo dataset").click().run(
        timeout=15
    )
    app.switch_page("ui/pages/detections.py").run(timeout=10)
    next(button for button in app.button if button.label == "Run detection").click().run(
        timeout=15
    )
    app.switch_page("ui/pages/overview.py").run(timeout=10)
    assert not app.exception

    expected = {
        "Assets": len(app.session_state["core.repository.core.models.entities.Asset"].list()),
        "Findings": len(
            app.session_state["core.repository.core.models.entities.Finding"].list()
        ),
        "Events": len(
            app.session_state["core.repository.core.models.entities.SecurityEvent"].list()
        ),
        "Alerts": len(app.session_state["core.repository.core.models.entities.Alert"].list()),
        "Incidents": len(
            app.session_state["core.repository.core.models.entities.Incident"].list()
        ),
        "Correlations": len(
            app.session_state["core.repository.core.models.entities.Correlation"].list()
        ),
    }
    displayed = {metric.label: metric.value for metric in app.metric}
    for label, count in expected.items():
        assert displayed[label] == f"{count:,}"
