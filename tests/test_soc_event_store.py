"""Project-wide SOC event deduplication, count limits, and estimates."""

import pytest

import modules.soc.event_store as event_store_module
from core.models import SecurityEvent
from core.repositories.in_memory import InMemoryRepository
from modules.soc.event_store import EventImportEstimate, EventLimitError, EventStore
from modules.soc.parsers.tabular import parse_tabular_logs

MAPPING = {"ts": "time", "src_ip": "ip", "uri": "uri", "status": "status"}


def _events(raw: bytes) -> list[SecurityEvent]:
    result = parse_tabular_logs(
        raw,
        "events.csv",
        project_id="PRJ-store0001",
        asset_id="AST-store0001",
        format="csv",
        mapping=MAPPING,
        timezone_name="UTC",
    )
    assert result.status == "ok"
    return result.events


def test_same_file_reimport_skips_duplicates_and_reports_estimates():
    store = EventStore(InMemoryRepository(SecurityEvent))
    batch = _events(b"time,ip,uri,status\n2026-12-14T10:00:00Z,192.0.2.1,/x,200\n")
    estimate = store.estimate("PRJ-store0001", batch)
    assert estimate.project_events == 0
    assert estimate.new_events == 1
    assert estimate.import_memory_bytes > 0
    assert estimate.total_memory_bytes > 0
    first = store.add_many("PRJ-store0001", batch)
    second = store.add_many("PRJ-store0001", batch)
    assert first.imported == 1 and first.duplicates_skipped == 0
    assert second.imported == 0 and second.duplicates_skipped == 1
    assert store.count_for_project("PRJ-store0001") == 1


def test_batch_internal_duplicates_are_skipped_once():
    store = EventStore(InMemoryRepository(SecurityEvent))
    event = _events(b"time,ip,uri,status\n2026-12-14T10:00:00Z,192.0.2.1,/x,200\n")[0]
    committed = store.add_many("PRJ-store0001", [event, event])
    assert committed.imported == 1
    assert committed.duplicates_skipped == 1
    assert store.count_for_project("PRJ-store0001") == 1


def test_project_event_cap_is_atomic_and_has_specific_capacity_message(monkeypatch):
    monkeypatch.setattr(event_store_module, "PROJECT_EVENT_CAP", 2)
    store = EventStore(InMemoryRepository(SecurityEvent))
    stored = _events(
        b"time,ip,uri,status\n"
        b"2026-12-14T10:00:00Z,192.0.2.1,/one,200\n"
        b"2026-12-14T10:00:01Z,192.0.2.2,/two,200\n"
    )
    store.add_many("PRJ-store0001", stored)
    incoming = _events(b"time,ip,uri,status\n2026-12-14T10:00:02Z,192.0.2.3,/three,200\n")
    estimate = store.estimate("PRJ-store0001", incoming)
    assert estimate.exceeds_project_cap
    with pytest.raises(EventLimitError, match=r"2 stored \+ 1 new unique events = 3"):
        store.add_many("PRJ-store0001", incoming)
    assert store.count_for_project("PRJ-store0001") == 2


def test_default_project_cap_and_capacity_message_are_fifty_thousand(monkeypatch):
    assert event_store_module.PROJECT_EVENT_CAP == 50_000
    store = EventStore(InMemoryRepository(SecurityEvent))
    incoming = _events(b"time,ip,uri,status\n2026-12-14T10:00:00Z,192.0.2.1,/new,200\n")
    estimate = EventImportEstimate(
        project_events=50_000,
        import_events=1,
        duplicates_skipped=0,
        new_events=1,
        projected_total=50_001,
        import_memory_bytes=1,
        total_memory_bytes=1,
        exceeds_project_cap=True,
    )
    monkeypatch.setattr(store, "estimate", lambda _project_id, _events: estimate)

    with pytest.raises(
        EventLimitError,
        match=r"Project event limit \(50,000\).*50,000 stored \+ 1 new unique events = 50,001",
    ):
        store.add_many("PRJ-store0001", incoming)
    assert store.count_for_project("PRJ-store0001") == 0


def test_project_dataframe_filters_before_materializing_requested_columns():
    repository = InMemoryRepository(SecurityEvent)
    first, repeated = _events(
        b"time,ip,uri,status\n"
        b"2026-12-14T10:00:00Z,192.0.2.1,/one,200\n"
        b"2026-12-14T10:00:01Z,192.0.2.2,/one,200\n"
    )
    other_project = first.model_copy(
        update={"id": "EVT-other-project", "project_id": "PRJ-other"}
    )
    repository.save(first)
    repository.save(repeated)
    repository.save(other_project)

    frame = EventStore(repository).dataframe_for_project(
        "PRJ-store0001",
        columns=("id", "uri"),
    )

    assert tuple(frame.columns) == ("id", "uri")
    assert frame["id"].tolist() == [first.id, repeated.id]
    assert frame["uri"].astype("string").tolist() == ["/one", "/one"]
    assert frame["uri"].dtype.name == "category"
