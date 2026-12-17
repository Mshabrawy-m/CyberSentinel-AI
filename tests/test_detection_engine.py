"""Deterministic window detection over columnar EventStore data."""

from datetime import UTC, datetime, timedelta
from pathlib import Path

from core.models import SecurityEvent
from core.repositories.in_memory import InMemoryRepository
from modules.detection.engine import DetectionEngine, parse_ioc_list
from modules.detection.loader import load_rules
from modules.soc.event_store import EventStore

RULES = Path(__file__).parents[1] / "data" / "rules"


def _event(index: int, *, seconds: int, **changes: object) -> SecurityEvent:
    values = {
        "id": f"EVT-{index:08x}",
        "project_id": "PRJ-detection",
        "asset_id": "AST-detection",
        "ts": datetime(2026, 12, 17, tzinfo=UTC) + timedelta(seconds=seconds),
        "src_ip": "192.0.2.10",
        "outcome": "failed_password",
        "action": "ssh_authentication",
        "source_id": "SRC-detection",
        **changes,
    }
    return SecurityEvent.model_validate(values)


def _run(events: list[SecurityEvent]):
    repository = InMemoryRepository(SecurityEvent)
    for event in events:
        repository.save(event)
    frame = EventStore(repository).dataframe_for_project("PRJ-detection")
    return DetectionEngine().run(frame, load_rules(RULES))


def test_failed_login_threshold_boundary_and_suppression():
    four = [_event(index, seconds=index * 10) for index in range(1, 5)]
    result = _run(four)
    assert not [alert for alert in result.alerts if alert.rule_id == "R001"]

    five = [_event(index, seconds=index * 30) for index in range(1, 6)]
    five.append(_event(20, seconds=135, tags={"assessment_activity"}))
    result = _run(five)
    alerts = [alert for alert in result.alerts if alert.rule_id == "R001"]
    assert len(alerts) == 1
    assert alerts[0].total_count == 5
    assert len(alerts[0].event_ids) == 5
    assert result.suppressed_count == 1
    assert alerts[0].severity.value == "medium"


def test_exact_window_edge_is_included_and_ids_are_stable_when_shuffled():
    events = [_event(index, seconds=(index - 1) * 30) for index in range(1, 6)]
    forward = _run(events)
    shuffled = _run([events[index] for index in (4, 1, 3, 0, 2)])
    forward_alerts = [alert for alert in forward.alerts if alert.rule_id == "R001"]
    shuffled_alerts = [alert for alert in shuffled.alerts if alert.rule_id == "R001"]
    assert [alert.id for alert in forward_alerts] == [alert.id for alert in shuffled_alerts]
    assert [alert.event_ids for alert in forward_alerts] == [
        alert.event_ids for alert in shuffled_alerts
    ]
    assert forward_alerts[0].window_end - forward_alerts[0].window_start == timedelta(minutes=2)


def test_ioc_list_validates_utf8_and_addresses():
    assert parse_ioc_list(b"192.0.2.1\n2001:db8::1\n192.0.2.1\n") == {
        "192.0.2.1",
        "2001:db8::1",
    }
