import json

from agents.analyst import AnalystAgent
from core.models import AgentRun, AuditLog, CorrelationState
from core.redaction import Redactor
from core.repositories.in_memory import InMemoryRepository
from integrations.llm import AIClient, EvidenceSummary, FakeProvider


def build_agent(responses):
    runs = InMemoryRepository(AgentRun)
    audits = InMemoryRepository(AuditLog)
    provider = FakeProvider(responses)
    return (
        AnalystAgent(
            client=AIClient(provider, Redactor()), model="configured-model",
            runs=runs, audits=audits,
        ),
        provider,
        runs,
        audits,
    )


def evidence():
    return [EvidenceSummary(
        id="EVD-12345678", title="Finding", summary="Observed user=alice at 192.0.2.10"
    )]


def result_json(*, summary="A finding was observed.", evidence_ids=None):
    return json.dumps({
        "summary": summary,
        "likely_impact": "Impact is not established by this evidence.",
        "evidence_ids": evidence_ids if evidence_ids is not None else ["EVD-12345678"],
        "known": ["The finding was imported."],
        "unknown": ["Whether it was exploited."],
        "not_proven": ["Successful exploitation."],
        "recommended_checks": ["Review the affected endpoint."],
        "confidence": 0.6,
    })


def test_analyst_accepts_typed_evidence_cited_output_pending_review():
    instance, provider, runs, audits = build_agent([result_json()])
    outcome = instance.run(
        question="Explain the finding.", target_id="FND-12345678", evidence=evidence(),
    )
    assert outcome.status == "completed" and outcome.output is not None
    assert outcome.output.evidence_ids == ["EVD-12345678"]
    run = runs.get(outcome.run_id)
    assert run.review_status.value == "pending" and run.output
    assert run.evidence_ids == ["EVD-12345678"]
    assert audits.list()[0].entity_id == run.id
    assert "alice" not in str(provider.requests)
    assert "BEGIN UNTRUSTED DATA BLOCK" in provider.requests[0][1]["content"]


def test_analyst_retries_invalid_json_once_then_fails_cleanly():
    instance, provider, runs, _audits = build_agent(["not json", "still not json"])
    outcome = instance.run(
        question="Explain.", target_id="FND-12345678", evidence=evidence(),
    )
    assert outcome.status == "failed" and outcome.output is None
    assert outcome.flags == ("ai_unavailable",)
    assert len(provider.requests) == 2
    assert runs.get(outcome.run_id).output is None


def test_analyst_rejects_unknown_evidence_and_unconfirmed_success():
    unknown, _provider, _runs, _audits = build_agent([
        result_json(evidence_ids=["EVD-UNKNOWN1"])
    ])
    invalid_citation = unknown.run(
        question="Explain.", target_id="FND-12345678", evidence=evidence(),
    )
    assert invalid_citation.status == "failed"
    assert invalid_citation.flags == ("unknown_evidence_id",)

    overclaim, _provider, _runs, _audits = build_agent([
        result_json(summary="The attack succeeded.")
    ])
    rejected = overclaim.run(
        question="Explain.", target_id="FND-12345678", evidence=evidence(),
        correlation_state=CorrelationState.CORROBORATED,
    )
    assert rejected.status == "failed"
    assert rejected.flags == ("unconfirmed_success_claim",)


def test_analyst_allows_success_statement_only_for_confirmed_correlation():
    instance, _provider, _runs, _audits = build_agent([
        result_json(summary="The confirmed attack succeeded.")
    ])
    outcome = instance.run(
        question="Explain.", target_id="COR-12345678", evidence=evidence(),
        correlation_state=CorrelationState.CONFIRMED,
    )
    assert outcome.status == "completed"
