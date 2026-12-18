"""Read-only agent tools and run metadata checks using a fake provider."""

import json

import pandas as pd

from agents.base import BaseAgent
from agents.tools import ReadOnlyTools
from core.models import AgentRun, AuditLog, Finding
from core.redaction import Redactor
from core.repositories.in_memory import InMemoryRepository
from integrations.llm import AIClient, FakeProvider


def tools():
    finding = Finding(
        id="FND-12345678", asset_id="AST-12345678", title="SQL injection",
        kind="vulnerability", source="zap", severity="high", base_score=75.0,
        description="Observed for user=alice", evidence_ids=["EVD-12345678"],
        dedup_key="a" * 64,
    )
    events = pd.DataFrame(columns=["id", "asset_id", "ts", "source_type", "action", "outcome"])
    return ReadOnlyTools(asset_ids={finding.asset_id}, findings=[finding], alerts=[],
                         correlations=[], evidence=[], events=events)


def agent(responses, allowed=frozenset({"search_findings"})):
    runs, audits = InMemoryRepository(AgentRun), InMemoryRepository(AuditLog)
    provider = FakeProvider(responses)
    instance = BaseAgent(name="test", allowed_tools=allowed, tools=tools(),
                         client=AIClient(provider, Redactor()), model="configured-model",
                         runs=runs, audits=audits)
    return instance, provider, runs, audits


def test_read_only_tool_loop_records_hashes_and_counts():
    instance, provider, runs, audits = agent([
        json.dumps({"action": "tool", "tool_call": {
            "name": "search_findings", "arguments": {"query": "SQL"}}}),
        json.dumps({"action": "final", "claims": [
            {"text": "A finding was imported.", "evidence_ids": ["EVD-12345678"]}
        ], "analytic_estimate": 0.5}),
    ])
    result = instance.run("Review user=alice")
    assert result.status == "completed"
    run = runs.get(result.run_id)
    assert run.tool_calls == ["search_findings"] and run.model_calls == 2
    assert run.input_hash and run.input_tokens > 0 and run.output_tokens > 0
    assert run.output is None and "alice" not in run.model_dump_json()
    assert "alice" not in str(provider.requests)
    assert audits.list()[0].entity_id == run.id


def test_unlisted_tool_is_never_executed():
    instance, _provider, runs, audits = agent([
        json.dumps({"action": "tool", "tool_call": {"name": "write_file", "arguments": {}}})
    ])
    result = instance.run("Review")
    assert result.status == "failed" and result.flags == ("tool_not_allowed",)
    assert runs.get(result.run_id).tool_calls == []
    assert audits.list()


