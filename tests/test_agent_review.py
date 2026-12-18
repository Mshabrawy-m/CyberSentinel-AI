import json
from datetime import UTC, datetime

import pytest

from agents.review import review_agent_output
from core.models import AgentReviewStatus, AgentRun, AgentRunStatus, AuditLog
from core.repositories.in_memory import InMemoryRepository
from modules.reports.ai_sections import report_ai_sections

EVIDENCE_ID = "EVD-12345678"


def analyst_json(summary="A finding was observed.", evidence_id=EVIDENCE_ID):
    return json.dumps({
        "summary": summary,
        "likely_impact": "Impact is not established.",
        "evidence_ids": [evidence_id],
        "known": ["The finding was imported."],
        "unknown": ["Whether it was exploited."],
        "not_proven": ["Successful exploitation."],
        "recommended_checks": ["Review the affected endpoint."],
        "confidence": 0.6,
    })


def create_run():
    run = AgentRun(
        id="RUN-12345678",
        agent_name="analyst",
        agent_type="analyst",
        status=AgentRunStatus.COMPLETED,
        input_ref="a" * 64,
        target_id="FND-12345678",
        evidence_ids=[EVIDENCE_ID],
        output=analyst_json(),
    )
    runs = InMemoryRepository(AgentRun)
    audits = InMemoryRepository(AuditLog)
    runs.save(run)
    return run, runs, audits


def test_only_accepted_or_edited_output_is_report_eligible_and_audited():
    run, runs, audits = create_run()
    assert report_ai_sections(runs.list()) == []

    updated = review_agent_output(
        run_id=run.id, decision=AgentReviewStatus.ACCEPTED, actor="analyst-1",
        note="Reviewed against the evidence.", runs=runs, audits=audits,
        reviewed_at=datetime(2026, 12, 18, tzinfo=UTC),
    )
    sections = report_ai_sections(runs.list())
    assert updated.review_status == AgentReviewStatus.ACCEPTED
    assert len(sections) == 1 and sections[0].output["summary"] == "A finding was observed."
    audit = audits.list()[0]
    assert audit.actor == "analyst-1"
    assert audit.timestamp == updated.reviewed_at
    assert audit.details["note"] == "Reviewed against the evidence."


def test_edited_output_is_revalidated_and_used_in_report():
    run, runs, audits = create_run()
    edited = analyst_json(summary="Edited and evidence-linked.")
    review_agent_output(
        run_id=run.id, decision=AgentReviewStatus.EDITED, actor="analyst-2",
        note="Tightened the language.", runs=runs, audits=audits, edited_output=edited,
    )
    stored = runs.get(run.id)
    assert stored.output == run.output
    assert json.loads(stored.reviewed_output)["summary"] == "Edited and evidence-linked."
    assert report_ai_sections(runs.list())[0].output["summary"] == "Edited and evidence-linked."

    with pytest.raises(ValueError, match="not supplied"):
        review_agent_output(
            run_id=run.id, decision=AgentReviewStatus.EDITED, actor="analyst-2",
            note="Attempted unsupported citation.",
            runs=runs, audits=audits,
            edited_output=analyst_json(evidence_id="EVD-UNKNOWN1"),
        )


def test_rejected_output_is_kept_but_never_included_in_report():
    run, runs, audits = create_run()
    review_agent_output(
        run_id=run.id, decision=AgentReviewStatus.REJECTED, actor="analyst-3",
        note="Output overstates available evidence.", runs=runs, audits=audits,
    )
    stored = runs.get(run.id)
    assert stored.output == run.output and stored.review_status == AgentReviewStatus.REJECTED
    assert report_ai_sections(runs.list()) == []
    assert audits.list()[0].action == "agent_review_rejected"


def test_review_requires_actor_and_note():
    run, runs, audits = create_run()
    with pytest.raises(ValueError, match="name and review note"):
        review_agent_output(
            run_id=run.id, decision=AgentReviewStatus.ACCEPTED, actor="", note="",
            runs=runs, audits=audits,
        )
