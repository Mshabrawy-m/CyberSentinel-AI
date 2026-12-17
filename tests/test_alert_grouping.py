"""Deterministic source-and-asset alert grouping."""

from datetime import UTC, datetime, timedelta

from core.models import Alert, Severity
from modules.alerts.grouping import group_alerts


def _alert(
    alert_id: str,
    *,
    minute: int,
    ip: str = "192.0.2.20",
    asset: str = "AST-00000001",
    rule: str = "R004",
    severity: Severity = Severity.MEDIUM,
    count: int = 1,
) -> Alert:
    started = datetime(2026, 12, 17, tzinfo=UTC) + timedelta(minutes=minute)
    return Alert(
        id=alert_id,
        rule_id=rule,
        rule_version="1",
        asset_id=asset,
        src_ip=ip,
        event_ids=[f"EVT-{minute:08x}"],
        evidence_ids=[f"EVT-{minute:08x}"],
        severity=severity,
        total_count=count,
        window_start=started,
        window_end=started + timedelta(seconds=5),
    )


def test_groups_are_stable_and_use_source_asset_window_and_max_severity():
    alerts = [
        _alert("ALT-00000003", minute=12, rule="R008", severity=Severity.HIGH, count=3),
        _alert("ALT-00000001", minute=0, rule="R004", severity=Severity.LOW, count=2),
        _alert("ALT-00000002", minute=30, ip="192.0.2.21"),
        _alert("ALT-00000004", minute=43, asset="AST-00000002"),
    ]
    groups = group_alerts(alerts)
    shuffled = group_alerts(list(reversed(alerts)))
    assert [group.id for group in groups] == [group.id for group in shuffled]
    grouped = next(group for group in groups if group.src_ip == "192.0.2.20")
    assert grouped.alert_ids == ("ALT-00000001", "ALT-00000003")
    assert grouped.rule_ids == ("R004", "R008")
    assert grouped.severity == Severity.HIGH
    assert grouped.total_events == 5
    assert len(grouped.event_ids) == 2
    assert len(groups) == 3


def test_group_window_is_configurable_and_event_detail_is_capped_at_fifty():
    alerts = [
        _alert(f"ALT-{index:08x}", minute=index, count=60)
        for index in range(2)
    ]
    group = group_alerts(alerts, window_minutes=1)[0]
    assert len(group.event_ids) == 2
    assert group.total_events == 120
    many = [
        Alert(
            id=f"ALT-{index:08x}", rule_id="R004", rule_version="1",
            asset_id="AST-00000001", src_ip="192.0.2.20",
            event_ids=[f"EVT-{index * 200 + row:08x}" for row in range(200)],
            evidence_ids=["EVT-00000001"], severity=Severity.INFO,
            window_start=datetime(2026, 12, 17, tzinfo=UTC),
            window_end=datetime(2026, 12, 17, tzinfo=UTC), total_count=200,
        )
        for index in range(2)
    ]
    assert len(group_alerts(many)[0].event_ids) == 50


def test_group_window_does_not_chain_beyond_thirty_minutes_from_first_alert():
    alerts = [
        _alert(f"ALT-{index:08x}", minute=minute)
        for index, minute in enumerate((0, 29, 58), start=1)
    ]
    groups = group_alerts(alerts)
    assert len(groups) == 2
    assert len(groups[0].alert_ids) == 2
    assert len(groups[1].alert_ids) == 1
