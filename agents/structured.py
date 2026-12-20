"""Shared execution, provenance, and citation checks for typed agent outputs."""

import re
from dataclasses import dataclass
from typing import Generic, TypeVar

from pydantic import BaseModel

from core.ids import content_hash, stable_id
from core.models import (
    AgentReviewStatus,
    AgentRun,
    AgentRunStatus,
    AuditLog,
    CorrelationState,
)
from core.models.common import utc_now
from core.repositories.protocol import Repository
from integrations.llm import AIClient, EvidenceSummary

OutputT = TypeVar("OutputT", bound=BaseModel)
_SUCCESS_CLAIM = re.compile(
    r"\b(?:attack|exploit(?:ation)?|compromise|intrusion)\b.{0,100}"
    r"\b(?:succeed(?:ed)?|successful(?:ly)?|confirmed|occurred|was achieved)\b"
    r"|\b(?:succeed(?:ed)?|successful(?:ly)?|confirmed)\b.{0,100}"
    r"\b(?:attack|exploit(?:ation)?|compromise|intrusion)\b"
    r"|\b(?:attacker|intruder)\s+(?:has\s+)?(?:gained|obtained|established)\s+"
    r"(?:unauthorized\s+)?access\b",
    re.IGNORECASE | re.DOTALL,
)


@dataclass(frozen=True)
class AgentOutcome(Generic[OutputT]):
    run_id: str
    status: str
    output: OutputT | None
    flags: tuple[str, ...]
    evidence_ids: tuple[str, ...]
    prompt_hash: str
    input_tokens: int
    candidate_output: OutputT | None = None
    failure_code: str | None = None


class StructuredAgent(Generic[OutputT]):
    """Run one typed, evidence-grounded completion and save it pending review."""

    def __init__(
        self, *, name: str, instruction: str, output_type: type[OutputT],
        client: AIClient, model: str, runs: Repository[AgentRun],
        audits: Repository[AuditLog],
    ) -> None:
        self.name = name
        self.instruction = instruction
        self.output_type = output_type
        self.client = client
        self.model = model
        self.runs = runs
        self.audits = audits

    def run(
        self, *, question: str, evidence: list[EvidenceSummary], target_id: str,
        correlation_state: CorrelationState | None = None,
        validation_context: object | None = None,
    ) -> AgentOutcome[OutputT]:
        client = self.client.new_run()
        if correlation_state is not None:
            question = f"{question}\nCorrelation state: {correlation_state.value}."
        response = client.generate(
            model=self.model, instruction=self.instruction, question=question,
            evidence=evidence, output_type=self.output_type,
        )
        supplied_ids = set(response.evidence_ids)
        flags: list[str] = []
        output = response.output
        candidate_output = output
        status = "failed"
        if output is None:
            flags.append("ai_unavailable")
        else:
            citations = cited_evidence_ids(output)
            unknown_ids = citations - supplied_ids
            if not citations:
                output = None
                flags.append("insufficient_evidence")
            elif unknown_ids:
                output = None
                flags.append("unknown_evidence_id")
            else:
                reason = self._rejection_reason(output, correlation_state, validation_context)
                if reason:
                    output = None
                    flags.append(reason)
                else:
                    status = "completed"
        timestamp = utc_now()
        input_hash = content_hash({
            "question": client.redactor.redact_text(question),
            "evidence_ids": sorted(item.id for item in evidence),
        })
        run_id = stable_id("RUN", {
            "agent": self.name, "input": input_hash, "time": timestamp.isoformat(),
        })
        run = AgentRun(
            id=run_id,
            agent_name=self.name,
            agent_type=self.name,
            status=AgentRunStatus(status),
            input_ref=input_hash,
            input_hash=input_hash,
            target_id=target_id,
            evidence_ids=list(response.evidence_ids),
            allowed_actions=(
                sorted(validation_context)
                if isinstance(validation_context, frozenset)
                and all(isinstance(item, str) for item in validation_context)
                else []
            ),
            correlation_state=correlation_state,
            output=output.model_dump_json() if output is not None else None,
            review_status=AgentReviewStatus.PENDING,
            model_name=self.model,
            model_calls=client.budget.calls,
            input_tokens=client.budget.input_tokens,
            output_tokens=(len(output.model_dump_json()) + 3) // 4 if output else 0,
            flags=flags,
            created_at=timestamp,
        )
        self.runs.save(run)
        self.audits.save(AuditLog(
            id=stable_id("AUD", {"run": run_id, "action": "agent_run"}),
            action="agent_run",
            actor=self.name,
            entity_id=run_id,
            details={"input_hash": input_hash, "status": status},
        ))
        return AgentOutcome(
            run_id=run_id, status=status, output=output, flags=tuple(flags),
            evidence_ids=response.evidence_ids, prompt_hash=response.prompt_hash,
            input_tokens=response.input_tokens,
            candidate_output=candidate_output, failure_code=response.failure_code,
        )

    def _rejection_reason(
        self, output: OutputT, correlation_state: CorrelationState | None,
        validation_context: object | None,
    ) -> str | None:
        return None


def cited_evidence_ids(output: BaseModel) -> set[str]:
    """Collect citations from any nested output section."""
    identifiers: set[str] = set()

    def visit(value: object, key: str = "") -> None:
        if isinstance(value, dict):
            for child_key, child in value.items():
                visit(child, str(child_key))
        elif isinstance(value, list):
            if key in {"evidence_ids", "supporting_evidence_ids"}:
                identifiers.update(str(item) for item in value)
            else:
                for child in value:
                    visit(child, key)

    visit(output.model_dump(mode="python"))
    return identifiers


def contains_success_claim(text: str) -> bool:
    return bool(_SUCCESS_CLAIM.search(text))
