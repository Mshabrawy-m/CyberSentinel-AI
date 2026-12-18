"""Bounded, read-only agent execution with auditable run metadata."""

from dataclasses import dataclass
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, ValidationError, model_validator

from agents.tools import TOOL_NAMES, ReadOnlyTools
from core.ids import content_hash, stable_id
from core.models import AgentRun, AgentRunStatus, AuditLog
from core.models.common import utc_now
from core.repositories.protocol import Repository
from integrations.llm import AIClient, EvidenceSummary


class AgentModel(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)


class ToolCall(AgentModel):
    name: str = Field(max_length=80)
    arguments: dict[str, str | int] = Field(default_factory=dict)


class Claim(AgentModel):
    text: str = Field(max_length=2000)
    evidence_ids: list[str] = Field(default_factory=list, max_length=50)


class AgentStep(AgentModel):
    action: Literal["tool", "final"]
    tool_call: ToolCall | None = None
    claims: list[Claim] = Field(default_factory=list, max_length=30)
    analytic_estimate: float | None = Field(default=None, ge=0, le=1)

    @model_validator(mode="after")
    def valid_action(self) -> "AgentStep":
        if (self.action == "tool") != (self.tool_call is not None):
            raise ValueError("Tool calls are required only for tool actions.")
        if self.action == "tool" and self.claims:
            raise ValueError("Tool actions cannot contain final claims.")
        return self


@dataclass(frozen=True)
class AgentResult:
    run_id: str
    status: str
    claims: tuple[Claim, ...]
    analytic_estimate: float | None
    flags: tuple[str, ...]


class BaseAgent:
    """Run structured decisions against an explicit read-only tool allowlist."""

    def __init__(
        self, *, name: str, allowed_tools: frozenset[str], tools: ReadOnlyTools,
        client: AIClient, model: str, runs: Repository[AgentRun], audits: Repository[AuditLog],
    ) -> None:
        if not allowed_tools <= TOOL_NAMES:
            raise ValueError("Agent allowlist contains an unknown tool.")
        self.name = name
        self.allowed_tools = allowed_tools
        self.tools = tools
        self.client = client
        self.model = model
        self.runs = runs
        self.audits = audits

    def run(self, question: str, evidence: list[EvidenceSummary] | None = None) -> AgentResult:
        client = self.client.new_run()
        supplied = list(evidence or [])
        valid_evidence_ids = {item.id for item in supplied}
        contexts: list[str] = []
        calls: list[str] = []
        flags: list[str] = []
        claims: tuple[Claim, ...] = ()
        estimate = None
        output_tokens = 0
        status = "failed"
        input_hash = content_hash({"question": client.redactor.redact_text(question),
                                   "evidence_ids": sorted(item.id for item in supplied)})
        timestamp = utc_now()
        run_id = stable_id("RUN", {"agent": self.name, "input": input_hash,
                                    "time": timestamp.isoformat()})
        try:
            while True:
                instruction = (
                    "Return a final answer with claims and evidence IDs, or request one tool. "
                    "Allowed tools and arguments: " + _tool_help(self.allowed_tools)
                )
                response = client.generate(
                    model=self.model, instruction=instruction, question=question,
                    evidence=supplied, output_type=AgentStep, tool_context=contexts,
                )
                if response.output is None:
                    flags.append("ai_unavailable")
                    break
                step = response.output
                output_tokens += (len(step.model_dump_json()) + 3) // 4
                if step.action == "final":
                    unknown_ids = {
                        evidence_id
                        for claim in step.claims
                        for evidence_id in claim.evidence_ids
                        if evidence_id not in valid_evidence_ids
                    }
                    if unknown_ids:
                        flags.append("unknown_evidence_id")
                        break
                    claims = tuple(
                        claim if claim.evidence_ids else Claim(text="insufficient evidence")
                        for claim in step.claims
                    )
                    estimate = step.analytic_estimate
                    status = "completed"
                    break
                call = step.tool_call
                if call is None or call.name not in self.allowed_tools:
                    flags.append("tool_not_allowed")
                    break
                if len(calls) >= 6:
                    flags.append("tool_budget_exhausted")
                    break
                try:
                    result = self.tools.execute(call.name, call.arguments)
                except (ValueError, ValidationError):
                    flags.append("invalid_tool_arguments")
                    break
                calls.append(call.name)
                contexts.append(result.context[:2000])
                valid_evidence_ids.update(item.id for item in result.evidence)
                by_id = {item.id: item for item in supplied}
                by_id.update({item.id: item for item in result.evidence})
                supplied = list(by_id.values())
        finally:
            run = AgentRun(
                id=run_id, agent_name=self.name, status=AgentRunStatus(status),
                input_ref=input_hash,
                input_hash=input_hash, tool_calls=calls, model_name=self.model,
                model_calls=client.budget.calls, input_tokens=client.budget.input_tokens,
                output_tokens=output_tokens, flags=flags, created_at=timestamp,
            )
            self.runs.save(run)
            self.audits.save(AuditLog(
                id=stable_id("AUD", {"run": run_id, "action": "agent_run"}),
                action="agent_run", actor=self.name, entity_id=run_id,
                details={"input_hash": input_hash, "status": status,
                         "tool_calls": ",".join(calls)},
            ))
        return AgentResult(run_id, status, claims, estimate, tuple(flags))


def _tool_help(names: frozenset[str]) -> str:
    signatures = {
        "search_findings": "query, limit", "get_finding": "finding_id",
        "query_events": "asset_id, limit", "get_alert": "alert_id",
        "get_correlation": "correlation_id", "lookup_mitre": "query, limit",
        "get_evidence": "evidence_id",
    }
    return "; ".join(f"{name}({signatures[name]})" for name in sorted(names))
