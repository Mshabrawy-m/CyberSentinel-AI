"""Alert-group and incident investigation with validated ATT&CK references."""

from typing import ClassVar

from pydantic import Field

from agents.structured import StructuredAgent, contains_success_claim
from core.models import AgentRun, AuditLog, CorrelationState
from core.repositories.protocol import Repository
from integrations.llm import AIClient
from modules.mitre.service import load_attack_subset

from .base import AgentModel


class Hypothesis(AgentModel):
    description: str = Field(max_length=1000)
    supporting_evidence_ids: list[str] = Field(default_factory=list, max_length=30)
    what_would_falsify: str = Field(max_length=1000)


class InvestigatorOutput(AgentModel):
    timeline_summary: str = Field(max_length=3000)
    hypotheses: list[Hypothesis] = Field(default_factory=list, max_length=10)
    suggested_next_steps: list[str] = Field(default_factory=list, max_length=20)
    mitre_technique_ids: list[str] = Field(default_factory=list, max_length=20)
    evidence_ids: list[str] = Field(default_factory=list, max_length=50)
    confidence: float = Field(ge=0, le=1)


class SOCInvestigatorAgent(StructuredAgent[InvestigatorOutput]):
    TYPE: ClassVar[str] = "investigator"

    def __init__(
        self, *, client: AIClient, model: str, runs: Repository[AgentRun],
        audits: Repository[AuditLog],
    ) -> None:
        self.technique_ids = frozenset(item.id for item in load_attack_subset().techniques)
        super().__init__(
            name=self.TYPE,
            instruction=(
                "Investigate only the supplied alert-group or incident data and cited evidence. "
                "Summarize its timeline, give testable hypotheses with supporting evidence and "
                "what would falsify each, and suggest next checks. MITRE technique IDs must be "
                "selected only from the loaded ATT&CK subset. Do not invent facts or assert that "
                "an attack succeeded unless correlation_state is confirmed. Confidence is an "
                "analytic estimate."
            ),
            output_type=InvestigatorOutput,
            client=client, model=model, runs=runs, audits=audits,
        )

    def _rejection_reason(
        self, output: InvestigatorOutput, correlation_state: CorrelationState | None,
        validation_context: object | None,
    ) -> str | None:
        if set(output.mitre_technique_ids) - self.technique_ids:
            return "unknown_mitre_id"
        if correlation_state == CorrelationState.CONFIRMED:
            return None
        text = " ".join(
            [output.timeline_summary, *(item.description for item in output.hypotheses)]
        )
        return "unconfirmed_success_claim" if contains_success_claim(text) else None
