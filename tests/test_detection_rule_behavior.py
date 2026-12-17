"""Positive and negative checks for the bundled R001–R012 rules."""

from datetime import UTC, datetime, timedelta
from pathlib import Path

import pandas as pd
import pytest

from modules.detection.engine import DetectionEngine
from modules.detection.loader import load_rules

RULE_MAP = {rule.id: rule for rule in load_rules(Path(__file__).parents[1] / "data/rules")}
BASE = datetime(2026, 12, 17, tzinfo=UTC)


def _row(index: int, **values: object) -> dict[str, object]:
    row: dict[str, object] = {
        "id": f"EVT-{index:08x}",
        "project_id": "PRJ-rules",
        "asset_id": "AST-rules",
        "ts": BASE + timedelta(seconds=index),
        "src_ip": "192.0.2.10",
        "dest_port": None,
        "user": "analyst",
        "method": "GET",
        "uri": "/",
        "query": "",
        "status": 200,
        "ua": "Mozilla/5.0",
        "action": "http_request",
        "outcome": "success",
        "tags": [],
        "assessment_activity": False,
    }
    row.update(values)
    return row


def _run(rule_id: str, rows: list[dict[str, object]], **options):
    frame = pd.DataFrame(rows)
    frame["ts"] = pd.to_datetime(frame["ts"], utc=True)
    result = DetectionEngine().run(frame, [RULE_MAP[rule_id]], **options)
    return result


@pytest.mark.parametrize(
    ("rule_id", "positive", "negative"),
    [
        (
            "R001",
            [_row(i, action="ssh_authentication", outcome="failed_password") for i in range(5)],
            [_row(i, action="ssh_authentication", outcome="failed_password") for i in range(4)],
        ),
        (
            "R002",
            [
                _row(i, action="ssh_authentication", outcome="failed_password", user=f"u{i}")
                for i in range(10)
            ],
            [
                _row(i, action="ssh_authentication", outcome="failed_password", user=f"u{i}")
                for i in range(9)
            ],
        ),
        (
            "R003",
            [
                *[
                    _row(i, action="ssh_authentication", outcome="failed_password")
                    for i in range(5)
                ],
                _row(6, action="ssh_authentication", outcome="accepted_password"),
            ],
            [
                *[
                    _row(i, action="ssh_authentication", outcome="failed_password")
                    for i in range(4)
                ],
                _row(6, action="ssh_authentication", outcome="accepted_password"),
            ],
        ),
        (
            "R004",
            [_row(1, uri="/search?q=union%20select%20x")],
            [_row(1, uri="/search?q=ordinary")],
        ),
        (
            "R005",
            [
                _row(0, uri="/x?union%20select", status=200),
                *[_row(i, uri="/x?union%20select", status=500) for i in range(1, 6)],
            ],
            [_row(i, uri="/x", status=500) for i in range(5)],
        ),
        (
            "R006",
            [
                _row(i, action="firewall", dest_port=3000 + i, status=None)
                for i in range(15)
            ],
            [
                _row(i, action="firewall", dest_port=3000 + i, status=None)
                for i in range(14)
            ],
        ),
        (
            "R007",
            [_row(i, status=404) for i in range(30)],
            [_row(i, status=404) for i in range(29)],
        ),
        (
            "R008",
            [_row(1, ua="Nikto/2.5")],
            [_row(1, ua="Mozilla/5.0")],
        ),
        (
            "R009",
            [_row(1, uri="/files/%252e%252e/etc/passwd")],
            [_row(1, uri="/files/report.txt")],
        ),
        (
            "R010",
            [_row(1, uri="/?q=%253Cscript%253E")],
            [_row(1, uri="/?q=hello")],
        ),
        (
            "R011",
            [_row(1, uri="/admin/login", ts=BASE.replace(hour=2))],
            [_row(1, uri="/public", ts=BASE.replace(hour=2))],
        ),
        (
            "R012",
            [_row(1, src_ip="203.0.113.9")],
            [_row(1, src_ip="192.0.2.10")],
        ),
    ],
)
def test_rule_positive_and_negative_cases(rule_id, positive, negative):
    options = {"ioc_ips": {"203.0.113.9"}} if rule_id == "R012" else {}
    if rule_id == "R006":
        positive[0]["dest_port"] = 3000
    assert _run(rule_id, positive, **options).alerts, rule_id
    assert not _run(rule_id, negative, **options).alerts, rule_id


def test_r006_without_destination_port_reports_not_applicable():
    result = _run("R006", [_row(1)])
    assert result.not_applicable["R006"] == "rule not applicable: no destination port data"


def test_injection_like_uri_is_only_matched_as_data():
    result = _run("R009", [_row(1, uri="/search?q=../../etc/passwd")])
    assert result.alerts[0].event_ids == ["EVT-00000001"]


def test_404_rule_handles_nullable_status_column_with_float_dtype():
    positive = [_row(index, status=404) for index in range(30)]
    positive.append(_row(31, status=None))
    result = _run("R007", positive)
    assert result.alerts
    assert result.alerts[0].total_count == 30


def test_r004_alert_evidence_includes_full_qualifying_window():
    events = [
        _row(index, uri="/search?q=union%20select", query="union%20select")
        for index in range(1, 4)
    ]
    result = _run("R004", events)
    medium = next(alert for alert in result.alerts if alert.severity.value == "medium")
    assert medium.total_count == 3
    assert medium.event_ids == [f"EVT-{index:08x}" for index in range(1, 4)]
