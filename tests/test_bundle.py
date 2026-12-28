"""Project bundle validation, atomic import, and round-trip coverage."""

import hashlib
import json
from datetime import datetime, timezone

import pytest

from core.bundle import (
    MAX_BUNDLE_BYTES,
    BundleError,
    BundleRepositories,
    ProjectBundleService,
)
from core.models import (
    AgentRun,
    Alert,
    Asset,
    AuditLog,
    Correlation,
    CorrelationScore,
    CorrelationState,
    Finding,
    Incident,
    Project,
    SecurityEvent,
)
from core.repositories.in_memory import InMemoryRepository


def make_repositories() -> BundleRepositories:
    return BundleRepositories(
        projects=InMemoryRepository(Project),
        assets=InMemoryRepository(Asset),
        findings=InMemoryRepository(Finding),
        alerts=InMemoryRepository(Alert),
        incidents=InMemoryRepository(Incident),
        correlations=InMemoryRepository(Correlation),
        agent_runs=InMemoryRepository(AgentRun),
        audit=InMemoryRepository(AuditLog),
        events=InMemoryRepository(SecurityEvent),
    )


def seed_bundle_data(repositories: BundleRepositories) -> Project:
    project = Project(id="PRJ-bundle01", name="Bundle review")
    asset = Asset(
        id="AST-bundle01",
        project_id=project.id,
        name="Web app",
        type="web",
        ips=["192.0.2.55"],
        criticality="high",
        in_scope=True,
        authorization_note="Approved scope",
    )
    finding = Finding(
        id="FND-bundle01",
        asset_id=asset.id,
        title="Observed exposure",
        kind="exposure",
        source="manual",
        severity="medium",
        base_score=5.0,
        evidence_ids=["EVD-bundle01"],
        dedup_key="a" * 64,
    )
    event = SecurityEvent(
        id="EVT-bundle01",
        project_id=project.id,
        asset_id=asset.id,
        ts=datetime(2026, 1, 1, tzinfo=timezone.utc),
        src_ip="198.51.100.20",
        dest_ip="192.0.2.55",
        source_id="SRC-bundle01",
    )
    alert = Alert(
        id="ALT-bundle01",
        rule_id="R001",
        rule_version="1",
        event_ids=[event.id],
        evidence_ids=["EVD-bundle01"],
        severity="medium",
    )
    incident = Incident(id="INC-bundle01", title="Review", severity="medium", alert_ids=[alert.id])
    correlation = Correlation(
        id="COR-bundle01",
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
        evidence_ids=["EVD-bundle01"],
    )
    run = AgentRun(
        id="RUN-bundle01", agent_name="analyst", status="completed", input_ref=finding.id
    )
    audit = AuditLog(
        id="AUD-bundle01",
        action="create_project",
        actor="analyst",
        entity_id=project.id,
    )
    repositories.projects.save(project)
    for record, repo in (
        (asset, repositories.assets),
        (finding, repositories.findings),
        (event, repositories.events),
        (alert, repositories.alerts),
        (incident, repositories.incidents),
        (correlation, repositories.correlations),
        (run, repositories.agent_runs),
        (audit, repositories.audit),
    ):
        repo.save(record)
    return project


def test_export_clear_and_import_preserves_counts_and_ids(monkeypatch):
    source = make_repositories()
    project = seed_bundle_data(source)
    raw = ProjectBundleService(source).export_bundle(project.id)
    assert b'"events"' not in raw

    destination = make_repositories()
    cleanup_calls = []
    monkeypatch.setattr(
        "core.bundle.release_memory",
        lambda: cleanup_calls.append("release"),
    )
    imported = ProjectBundleService(destination).import_bundle(raw)
    assert cleanup_calls == ["release"]
    assert imported.project.id == project.id
    assert {
        "projects": [record.id for record in destination.projects.list()],
        "assets": [record.id for record in destination.assets.list()],
        "findings": [record.id for record in destination.findings.list()],
        "alerts": [record.id for record in destination.alerts.list()],
        "incidents": [record.id for record in destination.incidents.list()],
        "correlations": [record.id for record in destination.correlations.list()],
        "agent_runs": [record.id for record in destination.agent_runs.list()],
    } == {
        "projects": [record.id for record in source.projects.list()],
        "assets": [record.id for record in source.assets.list()],
        "findings": [record.id for record in source.findings.list()],
        "alerts": [record.id for record in source.alerts.list()],
        "incidents": [record.id for record in source.incidents.list()],
        "correlations": [record.id for record in source.correlations.list()],
        "agent_runs": [record.id for record in source.agent_runs.list()],
    }
    assert len(destination.audit.list()) == len(source.audit.list()) + 1


def test_optional_event_export_round_trips_events():
    source = make_repositories()
    project = seed_bundle_data(source)
    raw = ProjectBundleService(source).export_bundle(project.id, include_events=True)
    destination = make_repositories()
    ProjectBundleService(destination).import_bundle(raw)
    assert [event.id for event in destination.events.list()] == ["EVT-bundle01"]


def test_rehashed_approval_is_accepted_but_unverified_and_not_confirmed():
    source = make_repositories()
    project = seed_bundle_data(source)
    correlation = source.correlations.get("COR-bundle01")
    assert correlation is not None
    source.correlations.save(
        correlation.model_copy(
            update={
                "state": CorrelationState.CONFIRMED,
                "score": 80,
                "score_breakdown": CorrelationScore(
                    time=20,
                    indicators=25,
                    pattern=15,
                    independent_sources=20,
                    penalty=0,
                ),
                "direct_indicator": True,
                "analyst_approved": True,
            }
        )
    )
    source.audit.save(
        AuditLog(
            id="AUD-bundle01",
            action="correlation_approved",
            actor="analyst",
            entity_id=correlation.id,
            details={"note": "Original local approval."},
        )
    )
    payload = json.loads(ProjectBundleService(source).export_bundle(project.id))
    payload["audit"][0]["actor"] = "edited analyst"
    payload["audit"][0]["details"]["note"] = "Forged approval."
    raw = _rehash(payload)

    destination = make_repositories()
    imported = ProjectBundleService(destination).import_bundle(raw)
    stored = destination.audit.get("AUD-bundle01")
    imported_correlation = destination.correlations.get(correlation.id)

    assert imported.audit[0].actor == "edited analyst"
    assert stored is not None
    assert stored.imported is True
    assert stored.verified is False
    assert stored.integrity_status == "Imported - unverified"
    assert imported_correlation is not None
    assert imported_correlation.state == CorrelationState.CORROBORATED
    assert imported_correlation.analyst_approved is False
    assert any("unverified" in note for note in imported_correlation.not_proven)


@pytest.mark.parametrize(
    ("case", "error"),
    [
        ("tampered", "sha256"),
        ("schema", "schema_version"),
        ("malformed", "valid JSON"),
        ("oversize", "size limit"),
        ("extra", "unexpected"),
    ],
)
def test_import_rejects_invalid_bundle_without_mutating_repositories(case, error):
    source = make_repositories()
    project = seed_bundle_data(source)
    raw = ProjectBundleService(source).export_bundle(project.id)
    invalid = {
        "tampered": _tamper_hash,
        "schema": lambda value: _with_payload_change(value, "schema_version", 99),
        "malformed": lambda value: b"{bad json",
        "oversize": lambda value: b" " * (MAX_BUNDLE_BYTES + 1),
        "extra": _with_extra,
    }[case](raw)
    destination = make_repositories()
    with pytest.raises(BundleError, match=error):
        ProjectBundleService(destination).import_bundle(invalid)
    assert all(not repository.list() for repository in _all_repositories(destination))


def _with_payload_change(raw: bytes, key: str, value: object) -> bytes:
    payload = json.loads(raw)
    payload[key] = value
    return _rehash(payload)


def _tamper_hash(raw: bytes) -> bytes:
    payload = json.loads(raw)
    payload["sha256"] = "0" * 64
    return json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()


def _with_extra(raw: bytes) -> bytes:
    payload = json.loads(raw)
    payload["unexpected"] = "rejected"
    return _rehash(payload)


def _rehash(payload: dict[str, object]) -> bytes:
    payload.pop("sha256", None)
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()
    payload["sha256"] = hashlib.sha256(canonical).hexdigest()
    return json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()


def _all_repositories(repositories: BundleRepositories) -> tuple[object, ...]:
    return (
        repositories.projects,
        repositories.assets,
        repositories.findings,
        repositories.alerts,
        repositories.incidents,
        repositories.correlations,
        repositories.agent_runs,
        repositories.audit,
        repositories.events,
    )


def test_bundle_requires_local_approval_for_imported_confirmation():
    source = make_repositories()
    project = seed_bundle_data(source)
    finding = source.findings.list()[0]
    scan_at = datetime(2026, 1, 1, tzinfo=timezone.utc)
    source.findings.save(finding.model_copy(update={"scan_at": scan_at}))
    result = source.correlations.list()[0]
    source.correlations.save(result.model_copy(update={
        "state": CorrelationState.CONFIRMED, "score": 80, "direct_indicator": True,
        "analyst_approved": True, "score_breakdown": CorrelationScore(
            time=20, indicators=25, pattern=15, independent_sources=20, penalty=0,
        ),
    }))
    event = source.events.list()[0]
    source.events.save(event.model_copy(update={
        "project_id": project.id, "asset_id": finding.asset_id, "dest_ip": None,
    }))
    service = ProjectBundleService(source)
    with pytest.raises(BundleError, match="audited approval"):
        service.import_bundle(service.export_bundle(project.id))
    source.audit.save(AuditLog(
        id="AUD-approval1", action="correlation_approved", actor="analyst",
        entity_id=result.id, details={"note": "Reviewed direct evidence."},
    ))
    raw = service.export_bundle(project.id, include_events=True)
    destination = make_repositories()
    imported = ProjectBundleService(destination).import_bundle(raw)
    assert imported.findings[0].scan_at == scan_at
    assert imported.correlations[0].state == CorrelationState.CORROBORATED
    assert imported.correlations[0].analyst_approved is False
    assert imported.events[0].id == event.id


def test_v1_bundle_with_legacy_zap_info_finding_migrates_to_observation():
    source = make_repositories()
    project = seed_bundle_data(source)
    legacy = Finding(
        id="FND-bundle02",
        asset_id="AST-bundle01",
        title="Informational ZAP alert",
        kind="observation",
        source="zap",
        severity="info",
        base_score=5.0,
        evidence_ids=["EVD-bundle02"],
        dedup_key="e" * 64,
    )
    source.findings.save(legacy)
    raw = ProjectBundleService(source).export_bundle(project.id)
    payload = json.loads(raw)
    assert payload["schema_version"] == 1
    next(item for item in payload["findings"] if item["id"] == legacy.id)["kind"] = "vulnerability"
    payload.pop("sha256")
    body = json.dumps(payload, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode(
        "utf-8"
    )
    payload["sha256"] = hashlib.sha256(body).hexdigest()
    legacy_raw = json.dumps(
        payload, ensure_ascii=False, sort_keys=True, separators=(",", ":")
    ).encode("utf-8")

    destination = make_repositories()
    imported = ProjectBundleService(destination).import_bundle(legacy_raw)
    assert imported.schema_version == 1
    assert destination.findings.get(legacy.id).kind == "observation"
    assert destination.findings.get("FND-bundle01").kind == "exposure"
