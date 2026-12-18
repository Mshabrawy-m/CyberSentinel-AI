"""Executive reporting from deterministic, evidence-linked report data."""

from typing import ClassVar

from pydantic import Field

from agents.structured import AgentOutcome, StructuredAgent
from core.models import AgentRun, AuditLog, CorrelationState
from core.repositories.protocol import Repository
from integrations.llm import AIClient, EvidenceSummary

from .base import AgentModel


class CitedText(AgentModel):
    text: str = Field(max_length=3000)
    evidence_ids: list[str] = Field(min_length=1, max_length=50)


class RemediationPriority(AgentModel):
    priority: int = Field(ge=1, le=10)
    action: str = Field(min_length=1, max_length=1000)
    rationale: str = Field(max_length=2000)
    evidence_ids: list[str] = Field(min_length=1, max_length=50)


class ReporterOutput(AgentModel):
    executive_summary: CitedText
    remediation_priorities: list[RemediationPriority] = Field(default_factory=list, max_length=20)


class ReporterAgent(StructuredAgent[ReporterOutput]):
    TYPE: ClassVar[str] = "reporter"
    INSTRUCTION: ClassVar[str] = (
        "Draft an executive summary and rank remediation priorities using only the "
        "supplied deterministic report data. Do not add facts, recommendations, or "
        "assumptions absent from the source data. Every section must cite supplied "
        "evidence IDs. Each remediation action must exactly match an action in the "
        "provided allowed_remediation_actions list. Confidence is an analytic estimate."
    )

    def __init__(
        self, *, client: AIClient, model: str, runs: Repository[AgentRun],
        audits: Repository[AuditLog],
    ) -> None:
        super().__init__(
            name=self.TYPE,
            instruction=self.INSTRUCTION,
            output_type=ReporterOutput,
            client=client, model=model, runs=runs, audits=audits,
        )

    def run(
        self, *, question: str, evidence: list[EvidenceSummary], target_id: str,
        allowed_actions: set[str], correlation_state: CorrelationState | None = None,
    ) -> AgentOutcome[ReporterOutput]:
        actions = frozenset(action.strip() for action in allowed_actions)
        return super().run(
            question=f"{question}\nAllowed remediation actions: {sorted(actions)}",
            evidence=evidence, target_id=target_id,
            correlation_state=correlation_state,
            validation_context=actions,
        )

    def _rejection_reason(
        self, output: ReporterOutput, correlation_state: CorrelationState | None,
        validation_context: object | None,
    ) -> str | None:
        allowed_actions = (
            validation_context if isinstance(validation_context, frozenset) else frozenset()
        )
        if any(item.action not in allowed_actions for item in output.remediation_priorities):
            return "unsupported_remediation_action"
        return super()._rejection_reason(output, correlation_state, validation_context)
