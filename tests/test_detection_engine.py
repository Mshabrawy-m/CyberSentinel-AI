"""Deterministic window detection over columnar EventStore data."""

from datetime import UTC, datetime, timedelta
from pathlib import Path

import pandas as pd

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


def test_rule_specific_project_frame_preserves_alerts_without_unused_columns():
    events = [_event(index, seconds=index * 30) for index in range(1, 6)]
    repository = InMemoryRepository(SecurityEvent)
    for event in events:
        repository.save(event)
    store = EventStore(repository)
    rules = load_rules(RULES)
    engine = DetectionEngine()
    full_frame = store.dataframe_for_project("PRJ-detection")
    columns = engine.required_event_columns(rules)
    detection_frame = store.dataframe_for_project("PRJ-detection", columns=columns)

    full_result = engine.run(full_frame, rules)
    detection_result = engine.run(detection_frame, rules)

    assert "source_id" not in detection_frame
    assert "project_id" not in detection_frame
    assert [alert.id for alert in detection_result.alerts] == [
        alert.id for alert in full_result.alerts
    ]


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


def test_replay_and_shuffled_input_produce_identical_alerts():
    base = datetime(2026, 12, 17, tzinfo=UTC)
    rows = []
    for index in range(30):
        rows.append(
            {
                "id": f"EVT-{index + 100:08x}",
                "project_id": "PRJ-detection",
                "asset_id": "AST-detection",
                "ts": base + timedelta(seconds=index * 2),
                "src_ip": "192.0.2.30",
                "user": f"user-{index % 10}",
                "action": "ssh_authentication",
                "outcome": "failed_password",
                "uri": "/search?q=union%20select",
                "query": "union%20select",
                "status": 500,
                "ua": "nikto/2.5",
                "assessment_activity": index == 29,
                "tags": ["assessment_activity"] if index == 29 else [],
            }
        )
    frame = pd.DataFrame(rows)
    frame["ts"] = pd.to_datetime(frame["ts"], utc=True)
    rules = load_rules(RULES)

    def signature(input_frame):
        result = DetectionEngine().run(
            input_frame,
            rules,
            ioc_ips={"192.0.2.30"},
        )
        return (
            result.suppressed_count,
            [
                (alert.id, alert.rule_id, alert.event_ids, alert.total_count, alert.window_start)
                for alert in result.alerts
            ],
        )

    expected = signature(frame)
    assert signature(frame.copy()) == expected
    assert signature(frame.sample(frac=1, random_state=41)) == expected


def test_threshold_event_one_second_beyond_window_does_not_complete_burst():
    events = [
        _event(index, seconds=seconds)
        for index, seconds in enumerate([0, 30, 60, 90, 121], start=1)
    ]
    result = _run(events)
    assert not [alert for alert in result.alerts if alert.rule_id == "R001"]
