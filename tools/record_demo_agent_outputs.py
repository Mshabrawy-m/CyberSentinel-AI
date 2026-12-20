"""Record live, evidence-grounded agent outputs for the synthetic demo dataset."""

from __future__ import annotations

import argparse
import json
import os
import subprocess
from pathlib import Path
from typing import Any

import pandas as pd
import streamlit as st
from streamlit.errors import StreamlitSecretNotFoundError

from agents.analyst import AnalystAgent
from agents.investigator import SOCInvestigatorAgent
from agents.recorded import (
    RECORDED_DEMO_PATH,
    RecordedAgentBundle,
    RecordedAgentOutput,
    RecordedModelNames,
    RecordedTokenTotals,
    build_recorded_bundle,
)
from agents.reporter import ReporterAgent
from agents.structured import AgentOutcome, cited_evidence_ids
from agents.tools import ReadOnlyTools
from core.models import (
    AgentRun,
    Alert,
    Asset,
    AuditLog,
    Evidence,
    Finding,
    ImportFieldMapping,
    ImportHistory,
    LogFieldMapping,
    Project,
    SecurityEvent,
)
from core.redaction import Redactor
from core.repositories.in_memory import InMemoryRepository
from integrations.llm import AIClient, EvidenceSummary, FakeProvider, GroqProvider
from integrations.llm.config import AIConfiguration
from modules.alerts import group_alerts
from modules.assets.service import AssetService
from modules.demo.service import DemoDatasetService
from modules.detection.engine import DetectionEngine
from modules.detection.loader import load_rules
from modules.import_history.service import ImportHistoryService
from modules.pentest.service import PentestImportService
from modules.projects.service import ProjectService
from modules.soc.event_store import EventStore
from modules.soc.service import SocLogService

ROOT = Path(__file__).parents[1]
RATE_LIMIT_MESSAGE = (
    "Recording stopped after the first HTTP 429; no retry was attempted and no file was saved."
)


class RecordingRateLimitError(RuntimeError):
    """Stop a recording immediately after the provider's first rate limit."""


def _configuration() -> AIConfiguration:
    try:
        return AIConfiguration.from_secrets(
            st.secrets,
            environment_key=os.environ.get("GROQ_API_KEY", ""),
            environment_model_main=os.environ.get("GROQ_MODEL_MAIN", ""),
            environment_model_fast=os.environ.get("GROQ_MODEL_FAST", ""),
        )
    except StreamlitSecretNotFoundError:
        return AIConfiguration.from_secrets(
            {},
            environment_key=os.environ.get("GROQ_API_KEY", ""),
            environment_model_main=os.environ.get("GROQ_MODEL_MAIN", ""),
            environment_model_fast=os.environ.get("GROQ_MODEL_FAST", ""),
        )


def _load_demo() -> tuple[list[Finding], list[Evidence], list[Alert], list[SecurityEvent]]:
    projects = InMemoryRepository(Project)
    assets = InMemoryRepository(Asset)
    audits = InMemoryRepository(AuditLog)
    findings = InMemoryRepository(Finding)
    evidence = InMemoryRepository(Evidence)
    history = InMemoryRepository(ImportHistory)
    mappings = InMemoryRepository(ImportFieldMapping)
    log_mappings = InMemoryRepository(LogFieldMapping)
    event_repository = InMemoryRepository(SecurityEvent)
    project_service = ProjectService(projects, assets, audits)
    asset_service = AssetService(projects, assets, audits)
    pentest = PentestImportService(
        projects=projects,
        assets=assets,
        findings=findings,
        evidence=evidence,
        audit=audits,
        import_history=ImportHistoryService(history),
        field_mappings=mappings,
    )
    soc_logs = SocLogService(
        projects=projects,
        assets=assets,
        field_mappings=log_mappings,
        event_store=EventStore(event_repository),
    )
    DemoDatasetService(project_service, asset_service, pentest, soc_logs).load(seed=281)
    events = event_repository.list()
    frame = pd.DataFrame([
        {**event.model_dump(mode="python"), "assessment_activity": event.assessment_activity}
        for event in events
    ])
    detection = DetectionEngine().run(frame, load_rules(ROOT / "data" / "rules"))
    return findings.list(), evidence.list(), detection.alerts, events


def record_demo_outputs(
    *,
    client: AIClient,
    model: str,
    model_fast: str = "not used by demo agents",
    output_path: Path = RECORDED_DEMO_PATH,
    app_commit: str | None = None,
    api_key: str = "",
    force: bool = False,
    dry_run: bool = False,
) -> Path | RecordedAgentBundle:
    """Run all demo agents, preserving rejected results and never overwriting silently."""
    if output_path.exists() and not force and not dry_run:
        raise FileExistsError("A recording already exists; pass --force to replace it.")
    findings, evidence_records, alerts, events = _load_demo()
    if not findings or not alerts:
        raise RuntimeError("The deterministic demo dataset produced no findings or alert groups.")
    event_frame = pd.DataFrame([
        {**event.model_dump(mode="python"), "assessment_activity": event.assessment_activity}
        for event in events
    ])
    tools = ReadOnlyTools(
        asset_ids={event.asset_id for event in events if event.asset_id},
        findings=findings,
        alerts=alerts,
        correlations=[],
        evidence=evidence_records,
        events=event_frame,
    )
    finding = sorted(findings, key=lambda item: item.id)[0]
    finding_summary = tools.execute("get_finding", {"finding_id": finding.id})
    finding_evidence = _with_details(tools, finding_summary.evidence)
    analyst_runs = InMemoryRepository(AgentRun)
    analyst = AnalystAgent(
        client=client, model=model, runs=analyst_runs, audits=InMemoryRepository(AuditLog),
    ).run(
        question=f"Explain this deterministic finding: {finding.model_dump_json()}",
        target_id=finding.id,
        evidence=finding_evidence,
    )
    _stop_on_rate_limit(analyst.failure_code)

    groups = group_alerts(alerts)
    if not groups:
        raise RuntimeError("The deterministic demo dataset produced no alert groups.")
    group = groups[0]
    event_summaries = _with_details(
        tools,
        [
            EvidenceSummary(
                id=event.id, title="Security event",
                summary=f"{event.ts.isoformat()} {event.source_type or 'unknown'} "
                f"{event.action or ''} {event.outcome or ''}"[:1000],
            )
            for event in events if event.id in group.event_ids
        ][:8],
    )
    investigator_runs = InMemoryRepository(AgentRun)
    investigator = SOCInvestigatorAgent(
        client=client,
        model=model,
        runs=investigator_runs,
        audits=InMemoryRepository(AuditLog),
    ).run(
        question=json.dumps({
            "alert_group_id": group.id,
            "source_ip": group.src_ip,
            "asset_id": group.asset_id,
            "rules": list(group.rule_ids),
            "event_count": group.total_events,
            "window_start": group.window_start.isoformat(),
            "window_end": group.window_end.isoformat(),
        }, sort_keys=True),
        target_id=group.id,
        evidence=event_summaries,
    )
    _stop_on_rate_limit(investigator.failure_code)

    action_options = {
        f"Review finding {item.id}: {item.title}" for item in findings[:10]
    }
    report_evidence = list(
        {item.id: item for item in [*finding_evidence, *event_summaries]}.values()
    )
    report_data = {
        "finding_count": len(findings),
        "alert_count": len(alerts),
        "finding_priorities": [
            {"id": item.id, "title": item.title, "severity": item.severity.value,
             "score": item.base_score, "evidence_ids": item.evidence_ids}
            for item in findings[:10]
        ],
        "allowed_remediation_actions": sorted(action_options),
    }
    reporter_runs = InMemoryRepository(AgentRun)
    reporter = ReporterAgent(
        client=client,
        model=model,
        runs=reporter_runs,
        audits=InMemoryRepository(AuditLog),
    ).run(
        question=json.dumps(report_data, ensure_ascii=False, sort_keys=True),
        target_id="synthetic-demo-report",
        evidence=report_evidence,
        allowed_actions=action_options,
    )
    _stop_on_rate_limit(reporter.failure_code)

    results = [
        ("analyst", finding.id, analyst),
        ("investigator", group.id, investigator),
        ("reporter", "synthetic-demo-report", reporter),
    ]
    outputs: list[RecordedAgentOutput] = []
    for agent_type, target_id, result in results:
        outputs.append(_record_result(
            agent_type=agent_type,
            target_id=target_id,
            result=result,
            api_key=api_key,
        ))
    runs = [*analyst_runs.list(), *investigator_runs.list(), *reporter_runs.list()]
    token_totals = RecordedTokenTotals(
        calls=sum(run.model_calls for run in runs),
        input_tokens=sum(run.input_tokens for run in runs),
        output_tokens=sum(run.output_tokens for run in runs),
    )
    safe_model, _ = _redact_configured_key(model, api_key)
    safe_fast_model, _ = _redact_configured_key(model_fast, api_key)
    bundle = build_recorded_bundle(
        dataset="Synthetic CyberSentinel demo dataset (seed 281)", outputs=outputs,
        model_names=RecordedModelNames(main=safe_model, fast=safe_fast_model),
        app_commit=app_commit or _app_commit(),
        token_totals=token_totals,
    )
    if dry_run:
        return bundle
    output_path.parent.mkdir(parents=True, exist_ok=True)
    serialized = json.dumps(bundle.model_dump(mode="json"), indent=2, ensure_ascii=False) + "\n"
    if api_key:
        serialized = serialized.replace(api_key, "[REDACTED]")
    if api_key and api_key in serialized:
        raise RuntimeError("Refusing to save a recording containing a configured credential.")
    output_path.write_text(serialized, encoding="utf-8")
    return output_path


def _record_result(
    *, agent_type: str, target_id: str, result: AgentOutcome[Any], api_key: str
) -> RecordedAgentOutput:
    candidate = result.candidate_output or result.output
    data = candidate.model_dump(mode="json") if candidate is not None else {}
    safe_data, credential_found = _redact_configured_key(data, api_key)
    citations = cited_evidence_ids(candidate) if candidate is not None else set()
    supplied = set(result.evidence_ids)
    unknown_ids = citations - supplied

    rejection_reason = None
    if credential_found:
        rejection_reason = "credential_redacted"
    elif result.failure_code:
        rejection_reason = result.failure_code
    elif result.flags:
        rejection_reason = result.flags[0]
    elif not citations:
        rejection_reason = "insufficient_evidence"
    elif unknown_ids:
        rejection_reason = "unknown_evidence_id"
    elif result.status != "completed":
        rejection_reason = "validation_failed"

    accepted = rejection_reason is None
    evidence_ids = sorted(citations & supplied) if candidate is not None else sorted(supplied)
    return RecordedAgentOutput(
        agent_type=agent_type,
        target_id=target_id,
        evidence_ids=evidence_ids,
        output=safe_data,
        status="accepted" if accepted else "rejected",
        rejection_reason=rejection_reason,
    )


def _redact_configured_key(value: Any, api_key: str) -> tuple[Any, bool]:
    if isinstance(value, str):
        found = bool(api_key and api_key in value)
        return (value.replace(api_key, "[REDACTED]") if found else value), found
    if isinstance(value, list):
        items = [_redact_configured_key(item, api_key) for item in value]
        return [item for item, _found in items], any(found for _item, found in items)
    if isinstance(value, dict):
        sanitized: dict[Any, Any] = {}
        found_any = False
        for key, child in value.items():
            safe_key, key_found = _redact_configured_key(key, api_key)
            safe_child, child_found = _redact_configured_key(child, api_key)
            sanitized[safe_key] = safe_child
            found_any = found_any or key_found or child_found
        return sanitized, found_any
    return value, False


def _stop_on_rate_limit(failure_code: str | None) -> None:
    if failure_code == "rate_limited":
        raise RecordingRateLimitError(RATE_LIMIT_MESSAGE)


def _app_commit() -> str:
    try:
        result = subprocess.run(
            ["git", "-C", str(ROOT), "rev-parse", "--short", "HEAD"],
            check=True,
            capture_output=True,
            text=True,
            timeout=5,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        raise RuntimeError("Unable to read the application commit for recording metadata.") from exc
    return result.stdout.strip()


def _with_details(tools: ReadOnlyTools, summaries: list[EvidenceSummary]) -> list[EvidenceSummary]:
    result: dict[str, EvidenceSummary] = {item.id: item for item in summaries}
    for item in summaries[:8]:
        detail = tools.execute("get_evidence", {"evidence_id": item.id})
        result.update({entry.id: entry for entry in detail.evidence})
    return list(result.values())


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--force", action="store_true", help="Replace an existing recording.")
    parser.add_argument(
        "--dry-run", action="store_true",
        help="Exercise the full recording path with FakeProvider without writing a file.",
    )
    parser.add_argument("--output", type=Path, default=RECORDED_DEMO_PATH)
    args = parser.parse_args()
    if args.dry_run:
        bundle = record_demo_outputs(
            client=AIClient(_dry_run_provider(), Redactor()),
            model="FakeProvider (dry-run)",
            model_fast="FakeProvider (dry-run)",
            output_path=args.output,
            app_commit=_app_commit(),
            dry_run=True,
        )
        print(
            f"Dry run complete: {len(bundle.outputs)} agent outputs; no file written."
        )
        return
    if args.output.exists() and not args.force:
        raise SystemExit("A recording already exists; pass --force to replace it.")
    config = _configuration()
    if not config.key_configured or not config.models_configured:
        raise SystemExit(
            "Configure GROQ_API_KEY, GROQ_MODEL_MAIN, and GROQ_MODEL_FAST in Streamlit secrets "
            "or environment variables before recording."
        )
    try:
        record_demo_outputs(
            client=AIClient(
                GroqProvider(
                    config.api_key.get_secret_value(), max_rate_limit_retries=0
                ),
                Redactor(),
            ),
            model=config.model_main,
            model_fast=config.model_fast,
            output_path=args.output,
            app_commit=_app_commit(),
            api_key=config.api_key.get_secret_value(),
            force=args.force,
        )
    except FileExistsError:
        raise SystemExit("A recording already exists; pass --force to replace it.") from None
    except RecordingRateLimitError as exc:
        raise SystemExit(str(exc)) from None
    print("Recorded sample saved; review accepted and rejected outputs before committing it.")


def _dry_run_provider() -> FakeProvider:
    return FakeProvider(_dry_run_responses())


def _dry_run_responses():
    def response(messages: list[dict[str, str]], schema: dict[str, Any]) -> str:
        content = messages[-1]["content"]
        payload_text = content.split("BEGIN UNTRUSTED DATA BLOCK\n", 1)[1]
        payload_text = payload_text.split("\nEND UNTRUSTED DATA BLOCK", 1)[0]
        payload = json.loads(payload_text)
        evidence = payload["evidence"]
        if not evidence:
            raise RuntimeError("Demo fixture lacks evidence needed for a FakeProvider dry run.")
        evidence_id = evidence[0]["id"]
        fields = schema["properties"]
        if "likely_impact" in fields:
            value = {
                "summary": "Synthetic finding reviewed.",
                "likely_impact": "Impact requires verification.",
                "evidence_ids": [evidence_id],
                "confidence": 0.5,
            }
        elif "timeline_summary" in fields:
            value = {
                "timeline_summary": "Synthetic alert group reviewed.",
                "evidence_ids": [evidence_id],
                "confidence": 0.5,
            }
        else:
            value = {
                "executive_summary": {
                    "text": "Synthetic demo report reviewed.",
                    "evidence_ids": [evidence_id],
                },
                "remediation_priorities": [],
            }
        return json.dumps(value)

    return [response, response, response]


if __name__ == "__main__":
    main()
