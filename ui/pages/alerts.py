"""Filter alert groups, inspect evidence, and record audited analyst decisions."""

import pandas as pd
import streamlit as st
from pydantic import ValidationError

from core.models import Alert, AlertStatus, Asset, AuditLog, Severity
from core.repositories.session import session_repository
from modules.alerts import AlertLifecycleService, group_alerts
from ui.components import (
    data_table,
    empty_state,
    evidence_ref,
    kpi_strip,
    page_header,
    provenance_label,
    severity_chip,
)
from ui.validation import validation_message

page_header(
    "Alerts",
    "Triage deterministic rule alerts and group related activity by source and asset.",
    key="alerts",
)
alert_repo = session_repository(Alert)
asset_repo = session_repository(Asset)
audit_repo = session_repository(AuditLog)
service = AlertLifecycleService(alert_repo, audit_repo)
alerts = alert_repo.list()
if not alerts:
    empty_state("No alerts are available. Import logs and run the deterministic detection rules.")
    st.stop()

group_window = st.number_input(
    "Alert grouping window (minutes)", min_value=1, max_value=1_440, value=30,
    key="alerts-group-window",
)
groups = group_alerts(alerts, window_minutes=int(group_window))
group_by_id = {group.id: group for group in groups}
group_by_alert = {
    alert_id: group for group in groups for alert_id in group.alert_ids
}
assets = {asset.id: asset.name for asset in asset_repo.list()}

kpi_strip(
    [
        ("Alerts", f"{len(alerts):,}"),
        ("Groups", f"{len(groups):,}"),
        ("Escalated", f"{sum(alert.status == AlertStatus.ESCALATED for alert in alerts):,}"),
    ]
)

st.subheader("Alert groups")
if groups:
    group_table = pd.DataFrame(
        [
            {
                "id": group.id,
                "source IP": group.src_ip,
                "asset": assets.get(group.asset_id, group.asset_id),
                "severity": group.severity.value,
                "rules": ", ".join(group.rule_ids),
                "alerts": len(group.alert_ids),
                "event matches": group.total_events,
                "window start": group.window_start.strftime("%Y-%m-%d %H:%M:%S UTC"),
            }
            for group in groups
        ]
    )
    data_table(
        group_table,
        alt="Deterministic alert groups by source IP and asset",
        key="alert-groups",
    )
else:
    empty_state("No alerts have both a source IP and asset for grouping.")

filters = st.columns(3)
with filters[0]:
    severity_filter = st.selectbox(
        "Severity",
        ["All", *[severity.value for severity in Severity]],
        key="alerts-severity-filter",
    )
with filters[1]:
    status_filter = st.selectbox(
        "Status", ["All", *[status.value for status in AlertStatus]], key="alerts-status-filter"
    )
with filters[2]:
    rule_filter = st.selectbox(
        "Rule", ["All", *sorted({alert.rule_id for alert in alerts})], key="alerts-rule-filter"
    )
second_filters = st.columns(2)
with second_filters[0]:
    asset_filter = st.selectbox(
        "Asset",
        ["All", *sorted({alert.asset_id for alert in alerts if alert.asset_id})],
        format_func=lambda value: "All assets" if value == "All" else assets.get(value, value),
        key="alerts-asset-filter",
    )
with second_filters[1]:
    group_filter = st.selectbox(
        "Group", ["All", *sorted(group_by_id)], key="alerts-group-filter"
    )

filtered = []
for alert in alerts:
    group = group_by_alert.get(alert.id)
    if severity_filter != "All" and alert.severity.value != severity_filter:
        continue
    if status_filter != "All" and alert.status.value != status_filter:
        continue
    if rule_filter != "All" and alert.rule_id != rule_filter:
        continue
    if asset_filter != "All" and alert.asset_id != asset_filter:
        continue
    if group_filter != "All" and (group is None or group.id != group_filter):
        continue
    filtered.append(alert)
filtered.sort(
    key=lambda alert: (-list(Severity).index(alert.severity), alert.window_start, alert.id)
)

st.subheader("Alerts")
if not filtered:
    empty_state("No alerts match these filters. Clear a filter or run detection on another source.")
else:
    rows = [
        {
            "id": alert.id,
            "severity": alert.severity.value,
            "status": alert.status.value,
            "rule": alert.rule_id,
            "asset": assets.get(alert.asset_id or "", alert.asset_id or "Unknown"),
            "source IP": str(alert.src_ip) if alert.src_ip else "Unknown",
            "group": group_by_alert[alert.id].id if alert.id in group_by_alert else "Ungrouped",
            "event matches": alert.total_count,
        }
        for alert in filtered
    ]
    data_table(
        pd.DataFrame(rows),
        alt="Filtered alerts by severity and triage status",
        key="alerts-table",
    )
    selected_alert_id = st.selectbox(
        "Alert detail", [alert.id for alert in filtered], key="alerts-detail-selection"
    )
    alert = next(item for item in filtered if item.id == selected_alert_id)
    group = group_by_alert.get(alert.id)
    provenance_label(
        f"rule {alert.rule_id} v{alert.rule_version}",
        ai_generated=False,
        key=f"alert-provenance-{alert.id.lower()}",
    )
    severity_chip(alert.severity)
    st.caption(
        f"Status: {alert.status.value}. Rule window: "
        f"{alert.window_start:%Y-%m-%d %H:%M:%S UTC} to "
        f"{alert.window_end:%Y-%m-%d %H:%M:%S UTC}."
    )
    st.caption(f"Rule group: {alert.rule_id}; group key: {alert.group_key}.")
    if group is not None:
        st.caption(
            f"Group {group.id}: rules {', '.join(group.rule_ids)}; "
            f"{group.total_events:,} event matches across {len(group.alert_ids)} alerts."
        )
        st.caption("Showing the first 50 stored event references for this group.")
        for index, event_id in enumerate(group.event_ids):
            evidence_ref(event_id, key=f"alert-group-event-{index}")
    else:
        st.caption(f"Showing up to 50 of {alert.total_count:,} stored event matches.")
        for index, event_id in enumerate(alert.event_ids[:50]):
            evidence_ref(event_id, key=f"alert-event-{index}")

    allowed = service.allowed_statuses(alert)
    if allowed:
        with st.form(f"alert-triage-form-{alert.id}"):
            target_status = st.selectbox(
                "New status",
                [alert.status, *allowed],
                format_func=lambda value: value.value.replace("_", " ").capitalize(),
                key=f"alert-triage-status-{alert.id}",
            )
            actor = st.text_input("Analyst *", value="analyst", key=f"alert-actor-{alert.id}")
            note = st.text_input("Audit note *", key=f"alert-note-{alert.id}")
            reason = st.text_input(
                "Reason * (required for false positive)", key=f"alert-reason-{alert.id}"
            )
            if st.form_submit_button("Save triage"):
                try:
                    service.transition(
                        alert.id,
                        target_status,
                        actor=actor,
                        note=note,
                        reason=reason,
                    )
                    st.success(f"Alert status changed to {target_status.value}.")
                    st.rerun()
                except (ValueError, ValidationError) as exc:
                    st.error(validation_message(exc))
    else:
        st.caption("This alert status is terminal under the current transition table.")

    with st.form(f"alert-severity-form-{alert.id}"):
        override_severity = st.selectbox(
            "Analyst severity override",
            list(Severity),
            index=list(Severity).index(alert.severity),
            format_func=lambda value: value.value.capitalize(),
            key=f"alert-severity-{alert.id}",
        )
        severity_actor = st.text_input(
            "Analyst for severity override *",
            value="analyst",
            key=f"alert-severity-actor-{alert.id}",
        )
        severity_reason = st.text_input(
            "Severity override reason *", key=f"alert-severity-reason-{alert.id}"
        )
        if st.form_submit_button("Save severity override"):
            try:
                if override_severity == alert.severity:
                    st.info("Select a different severity to record an override.")
                else:
                    service.override_severity(
                        alert.id,
                        override_severity,
                        actor=severity_actor,
                        reason=severity_reason,
                    )
                    st.success("Analyst severity override saved.")
                    st.rerun()
            except (ValueError, ValidationError) as exc:
                st.error(validation_message(exc))
