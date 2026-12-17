"""Audited alert status transitions and analyst severity overrides."""

from core.ids import stable_id
from core.models import Alert, AlertStatus, AuditLog, Severity
from core.models.common import utc_now
from core.repositories.protocol import Repository

ALLOWED_TRANSITIONS: dict[AlertStatus, frozenset[AlertStatus]] = {
    AlertStatus.NEW: frozenset({AlertStatus.TRIAGED}),
    AlertStatus.TRIAGED: frozenset(
        {AlertStatus.ESCALATED, AlertStatus.FALSE_POSITIVE, AlertStatus.CLOSED}
    ),
    AlertStatus.ESCALATED: frozenset({AlertStatus.FALSE_POSITIVE, AlertStatus.CLOSED}),
    AlertStatus.FALSE_POSITIVE: frozenset(),
    AlertStatus.CLOSED: frozenset(),
}


class AlertLifecycleService:
    """Apply the explicit alert lifecycle and append audit records."""

    def __init__(
        self,
        alerts: Repository[Alert],
        audit_logs: Repository[AuditLog],
    ) -> None:
        self._alerts = alerts
        self._audit_logs = audit_logs

    def allowed_statuses(self, alert: Alert) -> list[AlertStatus]:
        return sorted(ALLOWED_TRANSITIONS[alert.status], key=lambda status: status.value)

    def transition(
        self,
        alert_id: str,
        status: AlertStatus,
        *,
        actor: str,
        note: str,
        reason: str = "",
    ) -> Alert:
        alert = self._require_alert(alert_id)
        actor = actor.strip()
        note = note.strip()
        reason = reason.strip()
        if not actor:
            raise ValueError("A named analyst is required for alert changes.")
        if not note:
            raise ValueError("Add an audit note describing this alert change.")
        if status not in ALLOWED_TRANSITIONS[alert.status]:
            raise ValueError(f"Transition {alert.status.value} → {status.value} is not allowed.")
        if status == AlertStatus.FALSE_POSITIVE and not reason:
            raise ValueError("A reason is required when marking an alert false positive.")
        changed_at = utc_now()
        updated = alert.model_copy(update={"status": status})
        audit = self._audit(
            action="alert_status_changed",
            alert=alert,
            actor=actor,
            timestamp=changed_at,
            details={
                "from_status": alert.status.value,
                "to_status": status.value,
                "note": note,
                "reason": reason,
            },
        )
        self._alerts.save(updated)
        self._audit_logs.save(audit)
        return updated

    def override_severity(
        self,
        alert_id: str,
        severity: Severity,
        *,
        actor: str,
        reason: str,
    ) -> Alert:
        alert = self._require_alert(alert_id)
        actor = actor.strip()
        reason = reason.strip()
        if not actor:
            raise ValueError("A named analyst is required for severity overrides.")
        if not reason:
            raise ValueError("A reason is required for analyst severity overrides.")
        changed_at = utc_now()
        updated = alert.model_copy(update={"severity": severity})
        self._alerts.save(updated)
        self._audit_logs.save(
            self._audit(
                action="alert_severity_overridden",
                alert=alert,
                actor=actor,
                timestamp=changed_at,
                details={
                    "from_severity": alert.severity.value,
                    "to_severity": severity.value,
                    "reason": reason,
                },
            )
        )
        return updated

    def _require_alert(self, alert_id: str) -> Alert:
        alert = self._alerts.get(alert_id)
        if alert is None:
            raise ValueError(f"Alert {alert_id} does not exist.")
        return alert

    @staticmethod
    def _audit(
        *,
        action: str,
        alert: Alert,
        actor: str,
        timestamp,
        details: dict[str, str],
    ) -> AuditLog:
        return AuditLog(
            id=stable_id(
                "AUD",
                {
                    "action": action,
                    "entity_id": alert.id,
                    "timestamp": timestamp.isoformat(),
                    "details": details,
                },
            ),
            action=action,
            actor=actor,
            timestamp=timestamp,
            entity_id=alert.id,
            details=details,
        )
