"""Validate, audit, and gate analyst review decisions for agent output."""

import hashlib
from datetime import datetime
from typing import TypeAlias

from pydantic import BaseModel, ValidationError

from agents.analyst import AnalystOutput
from agents.investigator import InvestigatorOutput
from agents.reporter import ReporterOutput
from agents.structured import cited_evidence_ids, contains_success_claim
from core.ids import stable_id
from core.models import (
    AgentReviewStatus,
    AgentRun,
    AgentRunStatus,
    AuditLog,
    CorrelationState,
)
from core.models.common import utc_now
from core.repositories.protocol import Repository
from modules.mitre.service import load_attack_subset

AgentOutput: TypeAlias = AnalystOutput | InvestigatorOutput | ReporterOutput
_OUTPUT_TYPES: dict[str, type[BaseModel]] = {
    "analyst": AnalystOutput,
    "investigator": InvestigatorOutput,
    "reporter": ReporterOutput,
}


def parse_agent_output(run: AgentRun, raw: str) -> AgentOutput:
    """Validate schema, evidence references, and agent-specific postconditions."""
    output_type = _OUTPUT_TYPES.get(run.agent_type)
    if output_type is None:
        raise ValueError("This agent output type cannot be reviewed.")
    try:
        output = output_type.model_validate_json(raw)
    except ValidationError as exc:
        raise ValueError("Edited output must be valid JSON matching its agent schema.") from exc
    citations = cited_evidence_ids(output)
    if not citations:
        raise ValueError("Agent output must cite at least one evidence ID.")
    unknown_ids = citations - set(run.evidence_ids)
    if unknown_ids:
        raise ValueError("Agent output contains evidence IDs not supplied in this run.")
    if isinstance(output, InvestigatorOutput):
        known_techniques = {item.id for item in load_attack_subset().techniques}
        if set(output.mitre_technique_ids) - known_techniques:
            raise ValueError("Investigator output contains an unknown ATT&CK technique ID.")
    if isinstance(output, AnalystOutput) and run.correlation_state != CorrelationState.CONFIRMED:
        text = " ".join([output.summary, output.likely_impact, *output.known])
        if contains_success_claim(text):
            raise ValueError("Unconfirmed correlation output cannot claim attack success.")
    if isinstance(output, ReporterOutput):
        if any(item.action not in run.allowed_actions for item in output.remediation_priorities):
            raise ValueError("Reporter output contains an action absent from source data.")
    if isinstance(output, (AnalystOutput, InvestigatorOutput, ReporterOutput)):
        return output
    raise ValueError("This agent output does not match a reviewable schema.")


def review_agent_output(
    *, run_id: str, decision: AgentReviewStatus, actor: str, note: str,
    runs: Repository[AgentRun], audits: Repository[AuditLog], edited_output: str | None = None,
    reviewed_at: datetime | None = None,
) -> AgentRun:
    """Record an accept/edit/reject decision; edited output is revalidated."""
    if not isinstance(decision, AgentReviewStatus):
        raise ValueError("Review decision is invalid.")
    if decision == AgentReviewStatus.PENDING:
        raise ValueError("Choose Accept, Edit, or Reject.")
    reviewer = actor.strip()
    audit_note = note.strip()
    if not reviewer or not audit_note:
        raise ValueError("Analyst name and review note are required.")
    run = runs.get(run_id)
    if run is None:
        raise ValueError("Agent run not found.")
    if run.status != AgentRunStatus.COMPLETED or not run.output:
        raise ValueError("Only completed agent output can be reviewed.")
    parse_agent_output(run, run.output)
    replacement: str | None = None
    if decision == AgentReviewStatus.EDITED:
        if not edited_output:
            raise ValueError("Provide the edited JSON output.")
        validated = parse_agent_output(run, edited_output)
        replacement = validated.model_dump_json()
    moment = reviewed_at or utc_now()
    updated = AgentRun.model_validate({
        **run.model_dump(),
        "review_status": decision,
        "reviewed_output": replacement,
        "reviewed_by": reviewer,
        "review_note": audit_note,
        "reviewed_at": moment,
    })
    runs.save(updated)
    chosen = replacement or run.output
    audits.save(AuditLog(
        id=stable_id("AUD", {
            "run": run_id, "decision": decision.value, "time": moment.isoformat(),
        }),
        action=f"agent_review_{decision.value}",
        actor=reviewer,
        entity_id=run_id,
        timestamp=moment,
        details={
            "decision": decision.value,
            "note": audit_note,
            "output_hash": hashlib.sha256(chosen.encode("utf-8")).hexdigest(),
        },
    ))
    return updated


def reviewed_output_json(run: AgentRun) -> str | None:
    """Return report-eligible content only after accept or edit."""
    if run.review_status == AgentReviewStatus.ACCEPTED:
        return run.output
    if run.review_status == AgentReviewStatus.EDITED:
        return run.reviewed_output
    return None
