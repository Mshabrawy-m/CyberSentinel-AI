"""Select only human-reviewed agent outputs for report assembly."""

import json
from dataclasses import dataclass
from datetime import datetime

from agents.review import parse_agent_output, reviewed_output_json
from core.models import AgentReviewStatus, AgentRun, AgentRunStatus


@dataclass(frozen=True)
class ReviewedAISection:
    run_id: str
    agent_type: str
    target_id: str
    reviewed_by: str
    reviewed_at: datetime
    output: dict[str, object]


def report_ai_sections(runs: list[AgentRun]) -> list[ReviewedAISection]:
    """Return accepted or edited outputs; pending and rejected runs never enter reports."""
    sections = []
    for run in runs:
        if (
            run.status != AgentRunStatus.COMPLETED
            or run.review_status not in {AgentReviewStatus.ACCEPTED, AgentReviewStatus.EDITED}
            or run.target_id is None
        ):
            continue
        raw = reviewed_output_json(run)
        if raw is None:
            continue
        if run.reviewed_by is None or run.reviewed_at is None:
            raise ValueError(f"Reviewed agent run {run.id} is missing review metadata.")
        output = parse_agent_output(run, raw)
        sections.append(ReviewedAISection(
            run_id=run.id,
            agent_type=run.agent_type,
            target_id=run.target_id,
            reviewed_by=run.reviewed_by,
            reviewed_at=run.reviewed_at,
            output=json.loads(output.model_dump_json()),
        ))
    return sections
