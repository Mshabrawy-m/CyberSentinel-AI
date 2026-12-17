"""Deterministic alert grouping by source IP and asset."""

from dataclasses import dataclass
from datetime import datetime, timedelta

from core.ids import stable_id
from core.models import Alert, Severity

_SEVERITY_ORDER = {
    Severity.INFO: 0,
    Severity.LOW: 1,
    Severity.MEDIUM: 2,
    Severity.HIGH: 3,
    Severity.CRITICAL: 4,
}


@dataclass(frozen=True)
class AlertGroup:
    id: str
    src_ip: str
    asset_id: str
    alert_ids: tuple[str, ...]
    rule_ids: tuple[str, ...]
    severity: Severity
    total_events: int
    event_ids: tuple[str, ...]
    window_start: datetime
    window_end: datetime


def group_alerts(
    alerts: list[Alert], *, window_minutes: int = 30
) -> list[AlertGroup]:
    """Cluster alerts per source and asset when the next alert starts within the window."""
    if not 1 <= window_minutes <= 24 * 60:
        raise ValueError("Grouping window must be between 1 and 1,440 minutes.")
    gap = timedelta(minutes=window_minutes)
    partitions: dict[tuple[str, str], list[Alert]] = {}
    for alert in alerts:
        if alert.src_ip is None or alert.asset_id is None:
            continue
        key = (str(alert.src_ip), alert.asset_id)
        partitions.setdefault(key, []).append(alert)

    groups = []
    for (src_ip, asset_id), values in sorted(partitions.items()):
        values.sort(key=lambda item: (item.window_start, item.window_end, item.id))
        cluster: list[Alert] = []
        for alert in values:
            if cluster and alert.window_start > cluster[0].window_start + gap:
                groups.append(_make_group(src_ip, asset_id, cluster, window_minutes))
                cluster = []
            cluster.append(alert)
        if cluster:
            groups.append(_make_group(src_ip, asset_id, cluster, window_minutes))
    return sorted(groups, key=lambda item: (item.window_start, item.src_ip, item.asset_id, item.id))


def _make_group(
    src_ip: str, asset_id: str, alerts: list[Alert], window_minutes: int
) -> AlertGroup:
    alert_ids = tuple(sorted(alert.id for alert in alerts))
    rule_ids = tuple(sorted({alert.rule_id for alert in alerts}))
    event_ids = []
    seen_events = set()
    for alert in alerts:
        for event_id in alert.event_ids:
            if event_id not in seen_events:
                seen_events.add(event_id)
                event_ids.append(event_id)
                if len(event_ids) == 50:
                    break
        if len(event_ids) == 50:
            break
    return AlertGroup(
        id=stable_id(
            "ALG",
            {
                "asset_id": asset_id,
                "src_ip": src_ip,
                "alert_ids": alert_ids,
                "window_minutes": window_minutes,
            },
        ),
        src_ip=src_ip,
        asset_id=asset_id,
        alert_ids=alert_ids,
        rule_ids=rule_ids,
        severity=max((alert.severity for alert in alerts), key=_SEVERITY_ORDER.__getitem__),
        total_events=sum(alert.total_count for alert in alerts),
        event_ids=tuple(event_ids),
        window_start=min(alert.window_start for alert in alerts),
        window_end=max(alert.window_end for alert in alerts),
    )
