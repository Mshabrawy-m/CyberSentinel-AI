"""Record live, evidence-grounded agent outputs for the synthetic demo dataset."""

from __future__ import annotations

import json
import os
from pathlib import Path

import pandas as pd
import streamlit as st
from streamlit.errors import StreamlitSecretNotFoundError

from agents.analyst import AnalystAgent
from agents.investigator import SOCInvestigatorAgent
from agents.recorded import (
    RECORDED_DEMO_PATH,
    RecordedAgentOutput,
    build_recorded_bundle,
)
from agents.reporter import ReporterAgent
from agents.structured import cited_evidence_ids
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
from integrations.llm import AIClient, EvidenceSummary, GroqProvider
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


def _configuration() -> AIConfiguration:
    try:
        return AIConfiguration.from_secrets(
            st.secrets, environment_key=os.environ.get("GROQ_API_KEY", "")
        )
    except StreamlitSecretNotFoundError:
        return AIConfiguration.from_secrets({}, environment_key=os.environ.get("GROQ_API_KEY", ""))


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
    *, client: AIClient, model: str, output_path: Path = RECORDED_DEMO_PATH,
) -> Path:
    """Run all three agents on parsed synthetic demo records and save only validated results."""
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
    analyst = AnalystAgent(
        client=client, model=model, runs=InMemoryRepository(AgentRun),
        audits=InMemoryRepository(AuditLog),
    ).run(
        question=f"Explain this deterministic finding: {finding.model_dump_json()}",
        target_id=finding.id,
        evidence=finding_evidence,
    )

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
    investigator = SOCInvestigatorAgent(
        client=client,
        model=model,
        runs=InMemoryRepository(AgentRun),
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
    reporter = ReporterAgent(
        client=client,
        model=model,
        runs=InMemoryRepository(AgentRun),
        audits=InMemoryRepository(AuditLog),
    ).run(
        question=json.dumps(report_data, ensure_ascii=False, sort_keys=True),
        target_id="synthetic-demo-report",
        evidence=report_evidence,
        allowed_actions=action_options,
    )

    results = [
        ("analyst", finding.id, analyst),
        ("investigator", group.id, investigator),
        ("reporter", "synthetic-demo-report", reporter),
    ]
    outputs = []
    for agent_type, target_id, result in results:
        if result.status != "completed" or result.output is None:
            raise RuntimeError(
                f"{agent_type} recording failed validation: {', '.join(result.flags)}"
            )
        outputs.append(RecordedAgentOutput(
            agent_type=agent_type,
            target_id=target_id,
            evidence_ids=sorted(cited_evidence_ids(result.output)),
            output=result.output.model_dump(mode="json"),
        ))
    bundle = build_recorded_bundle(
        dataset="Synthetic CyberSentinel demo dataset (seed 281)", outputs=outputs,
    )
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(
        json.dumps(bundle.model_dump(mode="json"), indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )
    return output_path


def _with_details(tools: ReadOnlyTools, summaries: list[EvidenceSummary]) -> list[EvidenceSummary]:
    result: dict[str, EvidenceSummary] = {item.id: item for item in summaries}
    for item in summaries[:8]:
        detail = tools.execute("get_evidence", {"evidence_id": item.id})
        result.update({entry.id: entry for entry in detail.evidence})
    return list(result.values())


def main() -> None:
    config = _configuration()
    if not config.key_configured or not config.models_configured:
        raise SystemExit(
            "Configure GROQ_API_KEY, GROQ_MODEL_MAIN, and GROQ_MODEL_FAST in Streamlit secrets "
            "or environment variables before recording."
        )
    path = record_demo_outputs(
        client=AIClient(
            GroqProvider(config.api_key.get_secret_value()),
            Redactor(),
        ),
        model=config.model_main,
    )
    print(f"Recorded validated agent outputs to {path}")


if __name__ == "__main__":
    main()
