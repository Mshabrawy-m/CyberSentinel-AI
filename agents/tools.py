"""Read-only, project-scoped tools for agents."""

import json
from dataclasses import dataclass, field

import pandas as pd
from pydantic import BaseModel, ConfigDict, Field

from core.models import Alert, Correlation, Evidence, Finding
from integrations.llm import EvidenceSummary
from modules.mitre.service import load_mitre_service


class ToolArgs(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)


class SearchArgs(ToolArgs):
    query: str = Field(default="", max_length=200)
    limit: int = Field(default=10, ge=1, le=20)


class FindingArgs(ToolArgs):
    finding_id: str = Field(max_length=80)


class EventArgs(ToolArgs):
    asset_id: str = Field(max_length=80)
    limit: int = Field(default=20, ge=1, le=50)


class AlertArgs(ToolArgs):
    alert_id: str = Field(max_length=80)


class CorrelationArgs(ToolArgs):
    correlation_id: str = Field(max_length=80)


class EvidenceArgs(ToolArgs):
    evidence_id: str = Field(max_length=80)


_ARGUMENTS = {
    "search_findings": SearchArgs, "get_finding": FindingArgs, "query_events": EventArgs,
    "get_alert": AlertArgs, "get_correlation": CorrelationArgs, "lookup_mitre": SearchArgs,
    "get_evidence": EvidenceArgs,
}
TOOL_NAMES = frozenset(_ARGUMENTS)


@dataclass
class ToolResult:
    context: str = ""
    evidence: list[EvidenceSummary] = field(default_factory=list)


class ReadOnlyTools:
    """Expose only explicitly dispatched reads from one project."""

    def __init__(
        self, *, asset_ids: set[str], findings: list[Finding], alerts: list[Alert],
        correlations: list[Correlation], evidence: list[Evidence], events: pd.DataFrame,
    ) -> None:
        self.asset_ids = frozenset(asset_ids)
        self.findings = {item.id: item for item in findings if item.asset_id in asset_ids}
        self.alerts = {item.id: item for item in alerts if item.asset_id in asset_ids}
        self.correlations = {
            item.id: item for item in correlations if item.finding_id in self.findings
        }
        self.events = events.loc[events["asset_id"].isin(asset_ids)]
        allowed_ids = {eid for item in self.findings.values() for eid in item.evidence_ids}
        allowed_ids.update(eid for item in self.alerts.values() for eid in item.evidence_ids)
        allowed_ids.update(self.events["id"].astype(str))
        self.evidence = {item.id: item for item in evidence if item.id in allowed_ids}

    def execute(self, name: str, arguments: dict[str, str | int]) -> ToolResult:
        schema = _ARGUMENTS.get(name)
        if schema is None:
            raise ValueError("Tool is not allowed.")
        args = schema.model_validate(arguments)
        if name == "search_findings" and isinstance(args, SearchArgs):
            matches = [item for item in self.findings.values() if args.query.casefold() in
                       f"{item.title} {item.description}".casefold()]
            return self._finding_summaries(sorted(matches, key=lambda item: item.id)[:args.limit])
        if name == "get_finding" and isinstance(args, FindingArgs):
            item = self.findings.get(args.finding_id)
            return self._finding_summaries([item] if item else [])
        if name == "query_events" and isinstance(args, EventArgs):
            if args.asset_id not in self.asset_ids:
                return ToolResult("Asset not found in this project.")
            frame = self.events.loc[self.events["asset_id"].eq(args.asset_id)].sort_values(
                ["ts", "id"]
            ).head(args.limit)
            summaries = []
            for row in frame[["id", "ts", "source_type", "action", "outcome"]].itertuples():
                summaries.append(EvidenceSummary(
                    id=str(row.id), title="Security event",
                    summary=f"{row.ts} · {row.source_type or 'untyped'} · {row.action or ''} "
                    f"{row.outcome or ''}"[:1000],
                ))
            return ToolResult("Bounded event summaries.", summaries)
        if name == "get_alert" and isinstance(args, AlertArgs):
            alert = self.alerts.get(args.alert_id)
            if alert:
                return ToolResult("Alert summary.", [EvidenceSummary(
                    id=eid, title=f"Alert {alert.id}",
                    summary=f"Rule {alert.rule_id} v{alert.rule_version}, {alert.severity.value}.",
                ) for eid in alert.evidence_ids[:50]])
        if name == "get_correlation" and isinstance(args, CorrelationArgs):
            result = self.correlations.get(args.correlation_id)
            if result:
                return ToolResult("Correlation summary.", [EvidenceSummary(
                    id=eid, title=f"Correlation {result.id}",
                    summary=f"State {result.state.value}, heuristic score {result.score}.",
                ) for eid in result.evidence_ids[:50]])
        if name == "lookup_mitre" and isinstance(args, SearchArgs):
            matches = load_mitre_service().search(args.query)[:args.limit]
            lines = []
            for item in matches:
                line = f"{item.id} {item.name}: {item.description}"
                if sum(map(len, lines)) + len(line) > 1900:
                    break
                lines.append(line)
            return ToolResult("\n".join(lines))
        if name == "get_evidence" and isinstance(args, EvidenceArgs):
            item = self.evidence.get(args.evidence_id)
            if item:
                return ToolResult("Requested evidence detail.", [EvidenceSummary(
                    id=item.id, title="Evidence detail", summary=f"Locator {item.locator[:800]}.",
                    detail=(item.excerpt or "No excerpt stored.")[:8192],
                )])
            frame = self.events.loc[self.events["id"].eq(args.evidence_id)]
            if not frame.empty:
                row = frame.iloc[0]
                detail = {
                    key: str(row[key])[:1000] if key in row and pd.notna(row[key]) else ""
                    for key in ("ts", "src_ip", "uri", "status", "action", "outcome")
                }
                return ToolResult("Requested event detail.", [EvidenceSummary(
                    id=args.evidence_id, title="Event detail", summary="Normalized event fields.",
                    detail=json.dumps(detail),
                )])
        return ToolResult("No matching record in this project.")

    @staticmethod
    def _finding_summaries(findings: list[Finding]) -> ToolResult:
        return ToolResult("Finding summaries.", [
            EvidenceSummary(id=eid, title=item.title[:200],
                            summary=f"{item.id}: {item.description}"[:1000],
                            priority=int(item.base_score))
            for item in findings for eid in item.evidence_ids[:2]
        ])
