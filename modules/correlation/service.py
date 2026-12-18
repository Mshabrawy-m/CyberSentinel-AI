"""Persist correlation results and audit explicit analyst decisions."""

from datetime import datetime

import pandas as pd

from core.ids import stable_id
from core.models import Alert, AuditLog, Correlation, CorrelationState, Finding
from core.models.common import ensure_utc, utc_now
from core.repositories.protocol import Repository
from modules.correlation.engine import CorrelationEngine, classify_score


class CorrelationService:
    def __init__(
        self,
        findings: Repository[Finding],
        correlations: Repository[Correlation],
        audits: Repository[AuditLog],
        engine: CorrelationEngine | None = None,
    ) -> None:
        self.findings = findings
        self.correlations = correlations
        self.audits = audits
        self.engine = engine or CorrelationEngine()

    def run(
        self, finding: Finding, events: pd.DataFrame, alerts: list[Alert], *, window_days: int
    ) -> Correlation:
        result = self.engine.correlate(finding, events, alerts, window_days=window_days)
        for previous in self.correlations.list():
            if previous.finding_id != finding.id:
                continue
            if previous.id == result.id:
                return previous
        self._invalidate(finding.id, "Correlation evidence changed.")
        self.correlations.save(result)
        return result

    def set_scan_time(self, finding_id: str, scan_at: datetime, *, actor: str) -> Finding:
        actor = _required(actor, "Analyst name")
        finding = self.findings.get(finding_id)
        if finding is None:
            raise ValueError("Finding does not exist.")
        timestamp = ensure_utc(scan_at)
        updated = finding.model_copy(update={"scan_at": timestamp})
        self._invalidate(finding_id, "Scan time changed.")
        self.findings.save(updated)
        self._audit(
            "correlation_scan_time_set", finding_id, actor, {"scan_at": timestamp.isoformat()}
        )
        return updated

    def approve(self, correlation_id: str, *, actor: str, note: str) -> Correlation:
        actor, note = _required(actor, "Analyst name"), _required(note, "Approval reason")
        result = self._require(correlation_id)
        if (
            result.state != CorrelationState.CORROBORATED
            or result.score < self.engine.config.thresholds.confirmed
            or not result.direct_indicator
        ):
            raise ValueError(
                "Confirmation requires corroboration, score at least 80, and a direct indicator."
            )
        updated = Correlation.model_validate(
            {
                **result.model_dump(), "state": CorrelationState.CONFIRMED,
                "analyst_approved": True,
                "not_proven": ["Outcomes outside the reviewed evidence remain unverified."],
            }
        )
        self._audit("correlation_approved", result.id, actor, {"note": note})
        self.correlations.save(updated)
        return updated

    def revoke(self, correlation_id: str, *, actor: str, note: str) -> Correlation:
        actor, note = _required(actor, "Analyst name"), _required(note, "Revocation reason")
        result = self._require(correlation_id)
        if result.state != CorrelationState.CONFIRMED:
            raise ValueError("Only an approved correlation can be revoked.")
        state = classify_score(result.score, result.independent_source_count, self.engine.config)
        updated = Correlation.model_validate(
            {
                **result.model_dump(), "state": state, "analyst_approved": False,
                "not_proven": ["Exploitation is not proven without direct evidence and approval."],
            }
        )
        self._audit("correlation_approval_revoked", result.id, actor, {"note": note})
        self.correlations.save(updated)
        return updated

    def _require(self, correlation_id: str) -> Correlation:
        result = self.correlations.get(correlation_id)
        if result is None:
            raise ValueError("Correlation does not exist.")
        return result

    def _invalidate(self, finding_id: str, reason: str) -> None:
        for result in self.correlations.list():
            if result.finding_id == finding_id:
                if result.analyst_approved:
                    self._audit(
                        "correlation_approval_revoked", result.id, "system", {"note": reason}
                    )
                self.correlations.delete(result.id)

    def _audit(self, action: str, entity_id: str, actor: str, details: dict[str, str]) -> None:
        timestamp = utc_now()
        self.audits.save(
            AuditLog(
                id=stable_id("AUD", {"action": action, "entity": entity_id,
                                     "time": timestamp.isoformat(), "details": details}),
                action=action,
                actor=actor,
                timestamp=timestamp,
                entity_id=entity_id,
                details=details,
            )
        )


def _required(value: str, name: str) -> str:
    value = value.strip()
    if not value or len(value) > 1000:
        raise ValueError(f"{name} must contain 1 to 1,000 characters.")
    return value
