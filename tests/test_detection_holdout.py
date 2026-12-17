"""Sanity checks for the independently labeled detection holdout."""

import json
from pathlib import Path

from tools.evaluate_detection_holdout import evaluate

FIXTURE = Path(__file__).parent / "fixtures" / "detection_holdout"


def test_holdout_has_v2_labels_and_required_scenario_families() -> None:
    events = json.loads((FIXTURE / "events.json").read_text(encoding="utf-8"))
    labels = json.loads((FIXTURE / "labels.json").read_text(encoding="utf-8"))["events"]
    assert len(events) >= 30
    assert len(events) == len(labels)
    assert {event["id"] for event in events} == {label["event_id"] for label in labels}
    assert all({"label", "scenario_id", "expected_rules"} <= label.keys() for label in labels)
    scenarios = {label["scenario_id"] for label in labels}
    required = {
        "sqli-variant", "traversal-encoded", "xss-encoded-case", "auth-low-and-slow",
        "benign-union-blog", "benign-traversal-referrer", "benign-monitoring-agent",
    }
    assert required <= scenarios


def test_holdout_evaluation_reports_all_misses_and_false_positives() -> None:
    metrics, misses, false_positives = evaluate()
    by_rule = {row["rule_id"]: row for row in metrics}
    assert set(by_rule) == {f"R{number:03d}" for number in range(1, 13)}
    assert [(row["rule_id"], row["event_id"]) for row in misses] == [
        ("R004", "HOLD-0037"), ("R004", "HOLD-0040")
    ]
    assert false_positives == []
    assert by_rule["R004"]["recall"] < 1.0
