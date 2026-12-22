"""Project-scoped SOC field mapping persistence."""

import pytest

from core.models import Asset, LogFieldMapping, Project, SecurityEvent
from core.repositories.in_memory import InMemoryRepository
from modules.soc.event_store import EventStore
from modules.soc.parsers.tabular import parse_tabular_logs
from modules.soc.service import SocLogService


def test_log_field_mapping_is_reused_only_within_project_and_format():
    projects = InMemoryRepository(Project)
    projects.save(Project(id="PRJ-maptest", name="Mapping test"))
    mapping_repo = InMemoryRepository(LogFieldMapping)
    service = SocLogService(
        projects=projects,
        assets=InMemoryRepository(Asset),
        field_mappings=mapping_repo,
        event_store=EventStore(InMemoryRepository(SecurityEvent)),
    )
    fields = {"ts": "timestamp", "src_ip": "client"}
    saved = service.save_field_mapping("PRJ-maptest", "csv", fields)
    assert service.field_mapping("PRJ-maptest", "csv") == saved
    assert service.field_mapping("PRJ-maptest", "json") is None
    assert service.field_mapping("PRJ-other", "csv") is None


def test_tester_ips_tag_at_ingest_and_retag_when_asset_tester_ips_change(monkeypatch):
    cleanup_calls = []
    monkeypatch.setattr(
        "modules.soc.service.release_memory",
        lambda: cleanup_calls.append("release"),
    )
    projects = InMemoryRepository(Project)
    projects.save(Project(id="PRJ-tags", name="Tag test"))
    assets = InMemoryRepository(Asset)
    assets.save(
        Asset(
            id="AST-tags",
            project_id="PRJ-tags",
            name="Web host",
            type="web",
            criticality="medium",
            tester_ips=["192.0.2.10"],
        )
    )
    event_repo = InMemoryRepository(SecurityEvent)
    store = EventStore(event_repo)
    service = SocLogService(
        projects=projects,
        assets=assets,
        field_mappings=InMemoryRepository(LogFieldMapping),
        event_store=store,
    )
    parsed = parse_tabular_logs(
        b"ts,src_ip,uri\n2026-12-14T10:00:00Z,192.0.2.10,/check\n"
        b"2026-12-14T10:00:01Z,198.51.100.4,/login\n",
        "events.csv",
        project_id="PRJ-tags",
        asset_id="AST-tags",
        format="csv",
        mapping={"ts": "ts", "src_ip": "src_ip", "uri": "uri"},
        timezone_name="UTC",
    )
    result = service.commit_import("PRJ-tags", "AST-tags", parsed)
    assert result.imported == 2
    assert cleanup_calls == ["release"]
    tagged = store.list_for_project("PRJ-tags")
    assert sum("assessment_activity" in event.tags for event in tagged) == 1

    store.retag_asset("PRJ-tags", "AST-tags", {"198.51.100.4"})
    retagged = store.list_for_project("PRJ-tags")
    assert sum("assessment_activity" in event.tags for event in retagged) == 1
    assert "assessment_activity" in next(
        event.tags for event in retagged if str(event.src_ip) == "198.51.100.4"
    )
    assert "assessment_activity" not in next(
        event.tags for event in retagged if str(event.src_ip) == "192.0.2.10"
    )


def test_commit_import_reports_asset_disappearing_after_binding_validation(monkeypatch):
    projects = InMemoryRepository(Project)
    projects.save(Project(id="PRJ-race", name="Race test"))
    assets = InMemoryRepository(Asset)
    assets.save(
        Asset(
            id="AST-race",
            project_id="PRJ-race",
            name="Web host",
            type="web",
            criticality="medium",
        )
    )
    events = InMemoryRepository(SecurityEvent)
    service = SocLogService(
        projects=projects,
        assets=assets,
        field_mappings=InMemoryRepository(LogFieldMapping),
        event_store=EventStore(events),
    )
    parsed = parse_tabular_logs(
        b"ts,src_ip\n2026-12-14T10:00:00Z,192.0.2.10\n",
        "events.csv",
        project_id="PRJ-race",
        asset_id="AST-race",
        format="csv",
        mapping={"ts": "ts", "src_ip": "src_ip"},
        timezone_name="UTC",
    )
    original_get = assets.get
    calls = 0

    def disappear_on_second_read(record_id):
        nonlocal calls
        calls += 1
        return original_get(record_id) if calls == 1 else None

    monkeypatch.setattr(assets, "get", disappear_on_second_read)
    with pytest.raises(RuntimeError, match="disappeared after binding validation"):
        service.commit_import("PRJ-race", "AST-race", parsed)
    assert events.list() == []
