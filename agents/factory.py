"""Construct the supported agent types with shared run repositories."""

from typing import TypeAlias

from agents.analyst import AnalystAgent, AnalystOutput
from agents.base import AgentModel
from agents.investigator import InvestigatorOutput, SOCInvestigatorAgent
from agents.reporter import ReporterAgent, ReporterOutput
from agents.structured import AgentOutcome
from agents.targets import PreparedAgentTarget
from core.models import AgentRun, AuditLog, Correlation, Finding, Incident
from core.repositories.protocol import Repository
from integrations.llm import AIClient
from modules.alerts.grouping import AlertGroup

AgentOutputType: TypeAlias = AnalystOutput | InvestigatorOutput | ReporterOutput
AgentInstance: TypeAlias = AnalystAgent | SOCInvestigatorAgent | ReporterAgent

AGENT_INSTRUCTIONS = {
    "analyst": AnalystAgent.INSTRUCTION,
    "investigator": SOCInvestigatorAgent.INSTRUCTION,
    "reporter": ReporterAgent.INSTRUCTION,
}
OUTPUT_MODELS: dict[str, type[AgentModel]] = {
    "analyst": AnalystOutput,
    "investigator": InvestigatorOutput,
    "reporter": ReporterOutput,
}


def create_agent(
    agent_type: str, *, client: AIClient, model: str,
    runs: Repository[AgentRun], audits: Repository[AuditLog],
) -> AgentInstance:
    classes: dict[str, type[AgentInstance]] = {
        "analyst": AnalystAgent,
        "investigator": SOCInvestigatorAgent,
        "reporter": ReporterAgent,
    }
    agent_class = classes.get(agent_type)
    if agent_class is None:
        raise ValueError("Unsupported agent type.")
    return agent_class(client=client, model=model, runs=runs, audits=audits)


def preview_question(agent_type: str, target: PreparedAgentTarget) -> str:
    if agent_type == "reporter":
        return (
            f"{target.question}\nAllowed remediation actions: "
            f"{sorted(target.allowed_actions)}"
        )
    return target.question


def run_agent(
    agent: AgentInstance, target: Finding | Correlation | AlertGroup | Incident,
    prepared: PreparedAgentTarget,
) -> AgentOutcome[AgentOutputType]:
    if isinstance(agent, AnalystAgent):
        state = target.state if isinstance(target, Correlation) else None
        outcome = agent.run(
            question=prepared.question, target_id=prepared.target_id,
            evidence=list(prepared.evidence),
            correlation_state=state,
        )
    elif isinstance(agent, SOCInvestigatorAgent):
        outcome = agent.run(
            question=prepared.question, target_id=prepared.target_id,
            evidence=list(prepared.evidence),
        )
    else:
        outcome = agent.run(
            question=prepared.question, target_id=prepared.target_id,
            evidence=list(prepared.evidence),
            allowed_actions=set(prepared.allowed_actions),
        )
    return outcome
