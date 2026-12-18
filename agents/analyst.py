"""Finding and correlation analysis constrained to referenced evidence."""

from typing import ClassVar

from pydantic import Field

from agents.structured import StructuredAgent, contains_success_claim
from core.models import AgentRun, AuditLog, CorrelationState
from core.repositories.protocol import Repository
from integrations.llm import AIClient

from .base import AgentModel


class AnalystOutput(AgentModel):
    summary: str = Field(max_length=2000)
    likely_impact: str = Field(max_length=2000)
    evidence_ids: list[str] = Field(default_factory=list, max_length=50)
    known: list[str] = Field(default_factory=list, max_length=30)
    unknown: list[str] = Field(default_factory=list, max_length=30)
    not_proven: list[str] = Field(default_factory=list, max_length=30)
    recommended_checks: list[str] = Field(default_factory=list, max_length=20)
    confidence: float = Field(ge=0, le=1)


class AnalystAgent(StructuredAgent[AnalystOutput]):
    TYPE: ClassVar[str] = "analyst"
    INSTRUCTION: ClassVar[str] = (
        "Explain the supplied finding or correlation using only its supplied evidence. "
        "Separate known facts, unknowns, and what is not proven. Do not invent facts. "
        "Unless correlation_state is confirmed, do not state or imply that an attack "
        "succeeded. Cite only supplied evidence IDs. Confidence is an analytic estimate."
    )

    def __init__(
        self, *, client: AIClient, model: str,
        runs: Repository[AgentRun], audits: Repository[AuditLog],
    ) -> None:
        super().__init__(
            name=self.TYPE,
            instruction=self.INSTRUCTION,
            output_type=AnalystOutput,
            client=client, model=model, runs=runs, audits=audits,
        )

    def _rejection_reason(
        self, output: AnalystOutput, correlation_state: CorrelationState | None,
        validation_context: object | None,
    ) -> str | None:
        if correlation_state == CorrelationState.CONFIRMED:
            return None
        text = " ".join([output.summary, output.likely_impact, *output.known])
        return "unconfirmed_success_claim" if contains_success_claim(text) else None
