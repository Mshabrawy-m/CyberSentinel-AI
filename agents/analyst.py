"""Finding and correlation analysis constrained to referenced evidence."""

import re
from typing import ClassVar

from pydantic import Field

from agents.structured import StructuredAgent
from core.models import AgentRun, AuditLog, CorrelationState
from core.repositories.protocol import Repository
from integrations.llm import AIClient

from .base import AgentModel

_SUCCESS_CLAIM = re.compile(
    r"\b(?:attack|exploit(?:ation)?|compromise|intrusion)\b.{0,100}"
    r"\b(?:succeed(?:ed)?|successful(?:ly)?|confirmed|occurred|was achieved)\b"
    r"|\b(?:succeed(?:ed)?|successful(?:ly)?|confirmed)\b.{0,100}"
    r"\b(?:attack|exploit(?:ation)?|compromise|intrusion)\b"
    r"|\b(?:attacker|intruder)\s+(?:has\s+)?(?:gained|obtained|established)\s+"
    r"(?:unauthorized\s+)?access\b",
    re.IGNORECASE | re.DOTALL,
)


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

    def __init__(
        self, *, client: AIClient, model: str,
        runs: Repository[AgentRun], audits: Repository[AuditLog],
    ) -> None:
        super().__init__(
            name=self.TYPE,
            instruction=(
                "Explain the supplied finding or correlation using only its supplied evidence. "
                "Separate known facts, unknowns, and what is not proven. Do not invent facts. "
                "Unless correlation_state is confirmed, do not state or imply that an attack "
                "succeeded. Cite only supplied evidence IDs. Confidence is an analytic estimate."
            ),
            output_type=AnalystOutput,
            client=client, model=model, runs=runs, audits=audits,
        )

    def _rejection_reason(
        self, output: AnalystOutput, correlation_state: CorrelationState | None
    ) -> str | None:
        if correlation_state == CorrelationState.CONFIRMED:
            return None
        text = " ".join([output.summary, output.likely_impact, *output.known])
        return "unconfirmed_success_claim" if _SUCCESS_CLAIM.search(text) else None
