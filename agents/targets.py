"""Build bounded prompts only from project-scoped read-only evidence tools."""

import json
from dataclasses import dataclass

from agents.tools import ReadOnlyTools
from core.models import Correlation, CorrelationState, Finding, Incident
from integrations.llm import EvidenceSummary
from modules.alerts.grouping import AlertGroup


@dataclass(frozen=True)
class PreparedAgentTarget:
    target_id: str
    question: str
    evidence: tuple[EvidenceSummary, ...]
    correlation_state: CorrelationState | None
    allowed_actions: frozenset[str]


def prepare_agent_target(
    target: Finding | Correlation | AlertGroup | Incident, tools: ReadOnlyTools
) -> PreparedAgentTarget:
    """Query bounded summaries/details through the allowlisted read-only dispatcher."""
    summaries: dict[str, EvidenceSummary] = {}
    context: dict[str, object]
    correlation_state = None
    if isinstance(target, Finding):
        response = tools.execute("get_finding", {"finding_id": target.id})
        _add_summaries(summaries, response.evidence)
        context = {
            "target_type": "finding", "id": target.id, "asset_id": target.asset_id,
            "title": target.title, "severity": target.severity.value,
            "score": target.base_score, "status": target.status.value,
        }
    elif isinstance(target, Correlation):
        correlation_state = target.state
        response = tools.execute("get_correlation", {"correlation_id": target.id})
        _add_summaries(summaries, response.evidence)
        finding_result = tools.execute("get_finding", {"finding_id": target.finding_id})
        _add_summaries(summaries, finding_result.evidence)
        context = {
            "target_type": "correlation", "id": target.id,
            "finding_id": target.finding_id, "state": target.state.value,
            "score": target.score, "known": target.known, "unknown": target.unknown,
            "not_proven": target.not_proven,
        }
    elif isinstance(target, AlertGroup):
        for alert_id in target.alert_ids[:20]:
            _add_summaries(
                summaries, tools.execute("get_alert", {"alert_id": alert_id}).evidence
            )
        for event_id in target.event_ids[:8]:
            _add_summaries(
                summaries, tools.execute("get_evidence", {"evidence_id": event_id}).evidence
            )
        context = {
            "target_type": "alert_group", "id": target.id, "src_ip": target.src_ip,
            "asset_id": target.asset_id, "alert_ids": target.alert_ids,
            "rules": target.rule_ids, "severity": target.severity.value,
            "event_count": target.total_events, "window_start": target.window_start.isoformat(),
            "window_end": target.window_end.isoformat(),
        }
    else:
        for alert_id in target.alert_ids[:20]:
            _add_summaries(
                summaries, tools.execute("get_alert", {"alert_id": alert_id}).evidence
            )
        for finding_id in target.finding_ids[:20]:
            _add_summaries(
                summaries, tools.execute("get_finding", {"finding_id": finding_id}).evidence
            )
        context = {
            "target_type": "incident", "id": target.id, "title": target.title,
            "severity": target.severity.value, "status": target.status.value,
            "alert_ids": target.alert_ids, "finding_ids": target.finding_ids,
            "asset_id": target.asset_id, "created_at": target.created_at.isoformat(),
        }
    for evidence_id in list(summaries)[:8]:
        _add_summaries(
            summaries, tools.execute("get_evidence", {"evidence_id": evidence_id}).evidence
        )
    actions = _actions_for(context)
    return PreparedAgentTarget(
        target_id=str(context["id"]),
        question=json.dumps(context, ensure_ascii=False, sort_keys=True),
        evidence=tuple(list(summaries.values())[:50]),
        correlation_state=correlation_state,
        allowed_actions=frozenset(actions),
    )


def _add_summaries(
    target: dict[str, EvidenceSummary], values: list[EvidenceSummary]
) -> None:
    for item in values:
        target.setdefault(item.id, item)


def _actions_for(context: dict[str, object]) -> set[str]:
    target_type = str(context["target_type"])
    target_id = str(context["id"])
    if target_type == "finding":
        return {f"Review finding {target_id} and validate the affected asset."}
    if target_type == "correlation":
        return {f"Review correlated evidence for finding {context['finding_id']}."}
    if target_type == "alert_group":
        return {f"Review alert group {target_id} and validate its event references."}
    return {f"Review incident {target_id} and validate its linked alerts."}
