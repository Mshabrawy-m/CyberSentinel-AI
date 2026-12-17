"""Audited incident creation, status lifecycle, notes, and UTC timeline."""

from dataclasses import dataclass
from datetime import datetime, timezone

from core.ids import stable_id
from core.models import (
    Alert,
    AuditLog,
    Finding,
    Incident,
    IncidentNote,
    IncidentStatus,
    SecurityEvent,
    Severity,
)
from core.models.common import utc_now
from core.repositories.protocol import Repository
from modules.alerts.grouping import AlertGroup

ALLOWED_TRANSITIONS: dict[IncidentStatus, frozenset[IncidentStatus]] = {
    IncidentStatus.OPEN: frozenset({IncidentStatus.INVESTIGATING}),
    IncidentStatus.INVESTIGATING: frozenset({IncidentStatus.CONTAINED}),
    IncidentStatus.CONTAINED: frozenset(
        {IncidentStatus.RESOLVED, IncidentStatus.FALSE_POSITIVE}
    ),
    IncidentStatus.RESOLVED: frozenset(),
    IncidentStatus.FALSE_POSITIVE: frozenset(),
}
_SEVERITY_ORDER = {value: index for index, value in enumerate(Severity)}


@dataclass(frozen=True)
class TimelineEntry:
    timestamp: datetime
    kind: str
    record_id: str
    summary: str
    evidence_id: str | None = None


class IncidentService:
    """Use repositories only; callers supply the session-scoped adapters."""

    def __init__(
        self,
        incidents: Repository[Incident],
        alerts: Repository[Alert],
        events: Repository[SecurityEvent],
        findings: Repository[Finding],
        audit_logs: Repository[AuditLog],
    ) -> None:
        self._incidents = incidents
        self._alerts = alerts
        self._events = events
        self._findings = findings
        self._audit = audit_logs

    def create_from_group(
        self, group: AlertGroup, *, title: str, actor: str
    ) -> Incident:
        return self.create_from_alerts(
            list(group.alert_ids),
            title=title,
            actor=actor,
            alert_group_id=group.id,
        )

    def create_from_alerts(
        self,
        alert_ids: list[str],
        *,
        title: str,
        actor: str,
        alert_group_id: str | None = None,
    ) -> Incident:
        actor = actor.strip()
        title = title.strip()
        if not actor or not title:
            raise ValueError("A title and named analyst are required to create an incident.")
        alerts = [self._alerts.get(alert_id) for alert_id in sorted(set(alert_ids))]
        if not alerts or any(alert is None for alert in alerts):
            raise ValueError("Select one or more existing alerts before creating an incident.")
        records = [alert for alert in alerts if alert is not None]
        asset_ids = {alert.asset_id for alert in records if alert.asset_id}
        asset_id = next(iter(asset_ids)) if len(asset_ids) == 1 else None
        finding_ids = sorted(
            finding.id for finding in self._findings.list()
            if asset_id is not None and finding.asset_id == asset_id
        )
        created_at = utc_now()
        incident_id = stable_id(
            "INC",
            {"alert_ids": sorted(alert.id for alert in records), "group": alert_group_id},
        )
        incident = Incident(
            id=incident_id,
            title=title,
            severity=max((alert.severity for alert in records), key=_SEVERITY_ORDER.__getitem__),
            created_at=created_at,
            alert_ids=sorted(alert.id for alert in records),
            alert_group_id=alert_group_id,
            asset_id=asset_id,
            finding_ids=finding_ids,
        )
        self._incidents.save(incident)
        self._append_audit(
            action="incident_created",
            actor=actor,
            incident=incident,
            timestamp=created_at,
            details={"alert_count": str(len(records)), "group_id": alert_group_id or ""},
        )
        return incident

    def allowed_statuses(self, incident: Incident) -> list[IncidentStatus]:
        return sorted(ALLOWED_TRANSITIONS[incident.status], key=lambda item: item.value)

    def transition(
        self,
        incident_id: str,
        target: IncidentStatus,
        *,
        actor: str,
        note: str,
    ) -> Incident:
        incident = self._require_incident(incident_id)
        actor, note = actor.strip(), note.strip()
        if not actor or not note:
            raise ValueError("A named analyst and audit note are required for status changes.")
        if target not in ALLOWED_TRANSITIONS[incident.status]:
            raise ValueError(f"Transition {incident.status.value} → {target.value} is not allowed.")
        changed_at = utc_now()
        updated = incident.model_copy(update={"status": target})
        self._incidents.save(updated)
        self._append_audit(
            action="incident_status_changed",
            actor=actor,
            incident=updated,
            timestamp=changed_at,
            details={"from_status": incident.status.value, "to_status": target.value, "note": note},
        )
        return updated

    def add_note(self, incident_id: str, *, actor: str, body: str) -> Incident:
        incident = self._require_incident(incident_id)
        actor, body = actor.strip(), body.strip()
        if not actor or not body:
            raise ValueError("A named analyst and non-empty note are required.")
        if len(body) > 1000:
            raise ValueError("Incident notes are limited to 1,000 characters.")
        created_at = utc_now()
        note = IncidentNote(
            id=stable_id("INN", {"incident": incident.id, "actor": actor,
                                  "body": body, "created_at": created_at.isoformat()}),
            actor=actor,
            body=body,
            created_at=created_at,
        )
        updated = incident.model_copy(update={"notes": [*incident.notes, note]})
        self._incidents.save(updated)
        self._append_audit(
            action="incident_note_added",
            actor=actor,
            incident=updated,
            timestamp=created_at,
            details={"note_id": note.id, "note": body},
        )
        return updated

    def timeline(self, incident_id: str) -> list[TimelineEntry]:
        incident = self._require_incident(incident_id)
        entries: list[TimelineEntry] = []
        alerts = {alert.id: alert for alert in self._alerts.list()}
        event_ids: set[str] = set()
        for alert_id in incident.alert_ids:
            alert = alerts.get(alert_id)
            if alert is None:
                continue
            entries.append(
                TimelineEntry(alert.window_start, "alert", alert.id,
                              f"{alert.rule_id} alert ({alert.severity.value})", alert.id)
            )
            event_ids.update(alert.event_ids)
        for event in self._events.list():
            if event.id in event_ids:
                entries.append(
                    TimelineEntry(event.ts, "event", event.id,
                                  f"{event.method or 'event'} {event.uri or ''}".strip(), event.id)
                )
        for note in incident.notes:
            entries.append(
                TimelineEntry(note.created_at, "note", note.id,
                              f"{note.actor}: {note.body}", note.id)
            )
        return sorted(
            entries,
            key=lambda item: (item.timestamp.astimezone(timezone.utc), item.kind, item.record_id),
        )

    def related_findings(self, incident_id: str) -> list[Finding]:
        incident = self._require_incident(incident_id)
        if incident.asset_id is None:
            return []
        return sorted(
            (finding for finding in self._findings.list()
             if finding.asset_id == incident.asset_id),
            key=lambda finding: finding.id,
        )

    def _require_incident(self, incident_id: str) -> Incident:
        incident = self._incidents.get(incident_id)
        if incident is None:
            raise ValueError(f"Incident {incident_id} does not exist.")
        return incident

    def _append_audit(
        self,
        *,
        action: str,
        actor: str,
        incident: Incident,
        timestamp: datetime,
        details: dict[str, str],
    ) -> None:
        self._audit.save(
            AuditLog(
                id=stable_id("AUD", {"action": action, "entity": incident.id,
                                      "timestamp": timestamp.isoformat(), "details": details}),
                action=action,
                actor=actor,
                timestamp=timestamp,
                entity_id=incident.id,
                details=details,
            )
        )
