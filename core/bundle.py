"""Validated, content-hashed Project Bundle serialization."""

import hashlib
import hmac
import ipaddress
import json
from copy import deepcopy
from datetime import datetime
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, ValidationError, model_validator

from core.ids import stable_id
from core.memory import release_memory
from core.models import (
    AgentRun,
    Alert,
    Asset,
    AuditLog,
    Correlation,
    CorrelationState,
    Finding,
    FindingKind,
    Incident,
    Project,
    SecurityEvent,
    Severity,
)
from core.models.common import utc_now
from core.repositories.protocol import Repository

SCHEMA_VERSION = 1
APP_VERSION = "0.1.0"
MAX_BUNDLE_BYTES = 20 * 1024 * 1024


class BundleError(ValueError):
    """A bundle is too large, malformed, incompatible, or has a bad hash."""


class BundleData(BaseModel):
    """Strict project bundle body; unknown fields are rejected recursively."""

    model_config = ConfigDict(extra="forbid", strict=True)

    schema_version: int
    created_at: datetime
    app_version: str
    project: Project
    assets: list[Asset] = Field(default_factory=list)
    findings: list[Finding] = Field(default_factory=list)
    alerts: list[Alert] = Field(default_factory=list)
    incidents: list[Incident] = Field(default_factory=list)
    correlations: list[Correlation] = Field(default_factory=list)
    agent_runs: list[AgentRun] = Field(default_factory=list)
    audit: list[AuditLog] = Field(default_factory=list)
    events: list[SecurityEvent] | None = None

    @model_validator(mode="after")
    def confirmed_correlations_have_audit(self) -> "BundleData":
        decisions: dict[str, list[AuditLog]] = {}
        for entry in self.audit:
            if entry.action in {"correlation_approved", "correlation_approval_revoked"}:
                decisions.setdefault(entry.entity_id or "", []).append(entry)
        for result in self.correlations:
            if result.state != CorrelationState.CONFIRMED:
                continue
            history = sorted(
                decisions.get(result.id, []), key=lambda entry: (entry.timestamp, entry.id)
            )
            if (
                not history or history[-1].action != "correlation_approved"
                or not history[-1].details.get("note", "").strip()
            ):
                raise ValueError("Confirmed correlations require a current audited approval.")
        return self

    @property
    def record_count(self) -> int:
        return 1 + sum(
            len(records)
            for records in (
                self.assets,
                self.findings,
                self.alerts,
                self.incidents,
                self.correlations,
                self.agent_runs,
                self.audit,
                self.events or [],
            )
        )


class BundleRepositories:
    """Repository set used by the bundle service."""

    def __init__(
        self,
        *,
        projects: Repository[Project],
        assets: Repository[Asset],
        findings: Repository[Finding],
        alerts: Repository[Alert],
        incidents: Repository[Incident],
        correlations: Repository[Correlation],
        agent_runs: Repository[AgentRun],
        audit: Repository[AuditLog],
        events: Repository[SecurityEvent],
    ) -> None:
        self.projects = projects
        self.assets = assets
        self.findings = findings
        self.alerts = alerts
        self.incidents = incidents
        self.correlations = correlations
        self.agent_runs = agent_runs
        self.audit = audit
        self.events = events


class ProjectBundleService:
    """Create and import a project's portable JSON bundle."""

    def __init__(self, repositories: BundleRepositories) -> None:
        self._repos = repositories

    def export_bundle(self, project_id: str, *, include_events: bool = False) -> bytes:
        project = self._repos.projects.get(project_id)
        if project is None:
            raise BundleError(f"Project {project_id} does not exist.")
        assets = [record for record in self._repos.assets.list() if record.project_id == project_id]
        asset_ids = {record.id for record in assets}
        findings = [
            record for record in self._repos.findings.list() if record.asset_id in asset_ids
        ]
        finding_ids = {record.id for record in findings}
        events = [
            record
            for record in self._repos.events.list()
            if (record.project_id == project_id and record.asset_id in asset_ids)
        ]
        event_ids = {record.id for record in events}
        alerts = [
            record for record in self._repos.alerts.list() if set(record.event_ids) & event_ids
        ]
        alert_ids = {record.id for record in alerts}
        incidents = [
            record for record in self._repos.incidents.list() if set(record.alert_ids) & alert_ids
        ]
        incident_ids = {record.id for record in incidents}
        correlations = [
            record for record in self._repos.correlations.list() if record.finding_id in finding_ids
        ]
        correlation_ids = {record.id for record in correlations}
        related_ids = (
            {project_id}
            | asset_ids
            | finding_ids
            | event_ids
            | alert_ids
            | incident_ids
            | correlation_ids
        )
        agent_runs = [
            record for record in self._repos.agent_runs.list() if record.input_ref in related_ids
        ]
        related_ids.update(record.id for record in agent_runs)
        audits = [record for record in self._repos.audit.list() if record.entity_id in related_ids]
        body: dict[str, Any] = {
            "schema_version": SCHEMA_VERSION,
            "created_at": utc_now().isoformat(),
            "app_version": APP_VERSION,
            "project": project.model_dump(mode="json"),
            "assets": [record.model_dump(mode="json") for record in assets],
            "findings": [record.model_dump(mode="json") for record in findings],
            "alerts": [record.model_dump(mode="json") for record in alerts],
            "incidents": [record.model_dump(mode="json") for record in incidents],
            "correlations": [record.model_dump(mode="json") for record in correlations],
            "agent_runs": [record.model_dump(mode="json") for record in agent_runs],
            "audit": [record.model_dump(mode="json") for record in audits],
        }
        if include_events:
            body["events"] = [record.model_dump(mode="json") for record in events]
        digest = _body_hash(body)
        return _canonical_json({**body, "sha256": digest})

    def import_bundle(self, raw: bytes, *, source_name: str = "bundle.csbundle.json") -> BundleData:
        data = validate_bundle(raw)
        project_id = data.project.id
        if self._repos.projects.get(project_id) is not None:
            raise BundleError(f"Project {project_id} already exists in this session.")
        data = data.model_copy(
            update={
                "audit": [
                    record.model_copy(update={"imported": True, "verified": False})
                    for record in data.audit
                ],
                "correlations": [
                    record.model_copy(
                        update={
                            "state": CorrelationState.CORROBORATED,
                            "analyst_approved": False,
                            "not_proven": [
                                *record.not_proven,
                                "Imported approval was unverified; confirmation was not preserved.",
                            ],
                        }
                    )
                    if record.state == CorrelationState.CONFIRMED
                    else record
                    for record in data.correlations
                ],
            }
        )

        target_repositories = (
            (self._repos.assets, data.assets),
            (self._repos.findings, data.findings),
            (self._repos.alerts, data.alerts),
            (self._repos.incidents, data.incidents),
            (self._repos.correlations, data.correlations),
            (self._repos.agent_runs, data.agent_runs),
            (self._repos.audit, data.audit),
            (self._repos.events, data.events or []),
        )
        records = [record for repository, batch in target_repositories for record in batch]
        for record in records:
            if (
                hasattr(record, "project_id")
                and record.project_id is not None
                and record.project_id != project_id
            ):
                raise BundleError("Bundle contains records assigned to a different project.")
        for repository, batch in target_repositories:
            existing_ids = {record.id for record in repository.list()}
            if any(record.id in existing_ids for record in batch):
                raise BundleError("Bundle contains record IDs that already exist in this session.")

        self._repos.projects.save(data.project)
        for repository, batch in target_repositories:
            for record in batch:
                repository.save(record)
        timestamp = utc_now()
        self._repos.audit.save(
            AuditLog(
                id=stable_id(
                    "AUD",
                    {
                        "action": "import_bundle",
                        "project_id": project_id,
                        "ts": timestamp.isoformat(),
                    },
                ),
                action="import_bundle",
                actor="workspace user",
                timestamp=timestamp,
                entity_id=project_id,
                details={"source_name": source_name[:255]},
            )
        )
        release_memory()
        return data


def validate_bundle(raw: bytes) -> BundleData:
    """Verify byte cap, JSON syntax, strict model shape, version, and canonical hash."""
    if len(raw) > MAX_BUNDLE_BYTES:
        raise BundleError(f"Bundle exceeds the {MAX_BUNDLE_BYTES}-byte size limit.")
    try:
        decoded = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise BundleError("Bundle must be UTF-8 encoded JSON.") from exc
    try:
        payload = json.loads(decoded, object_pairs_hook=_unique_object)
    except (json.JSONDecodeError, ValueError) as exc:
        raise BundleError("Bundle is not valid JSON or contains duplicate object keys.") from exc
    if not isinstance(payload, dict):
        raise BundleError("Bundle JSON root must be an object.")
    supplied_hash = payload.pop("sha256", None)
    if not isinstance(supplied_hash, str) or len(supplied_hash) != 64:
        raise BundleError("Bundle sha256 is missing or malformed.")
    if payload.get("schema_version") != SCHEMA_VERSION:
        raise BundleError(f"Unsupported bundle schema_version: {payload.get('schema_version')!r}.")
    if not hmac.compare_digest(supplied_hash, _body_hash(payload)):
        raise BundleError("Bundle sha256 does not match its canonical JSON body.")
    try:
        data = BundleData.model_validate(_normalize_json_values(payload))
    except ValidationError as exc:
        first_error = exc.errors(include_url=False)[0]
        location = ".".join(str(part) for part in first_error["loc"])
        raise BundleError(f"Bundle validation failed at {location}: {first_error['msg']}.") from exc
    except (TypeError, ValueError) as exc:
        raise BundleError(f"Bundle contains an invalid timestamp or IP address: {exc}.") from exc
    return _migrate_legacy_findings(data)


def _migrate_legacy_findings(data: BundleData) -> BundleData:
    """Reclassify ZAP informational findings exported before kind=observation existed."""

    def _legacy(item: Finding) -> bool:
        return (
            item.kind == FindingKind.VULNERABILITY
            and item.source == "zap"
            and item.severity == Severity.INFO
        )

    if not any(_legacy(item) for item in data.findings):
        return data
    return data.model_copy(
        update={
            "findings": [
                item.model_copy(update={"kind": FindingKind.OBSERVATION}) if _legacy(item) else item
                for item in data.findings
            ]
        }
    )


def _body_hash(body: dict[str, Any]) -> str:
    return hashlib.sha256(_canonical_json(body)).hexdigest()


def _canonical_json(value: Any) -> bytes:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode(
        "utf-8"
    )


def _unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    value: dict[str, Any] = {}
    for key, item in pairs:
        if key in value:
            raise ValueError(f"duplicate JSON object key: {key}")
        value[key] = item
    return value


def _normalize_json_values(payload: dict[str, Any]) -> dict[str, Any]:
    """Convert JSON strings to the domain's explicit strict Python boundary types."""
    normalized = deepcopy(payload)
    datetime_fields = {
        "created_at", "timestamp", "ts", "original_ts", "window_start", "window_end", "scan_at"
    }
    ip_fields = {"ips", "tester_ips"}

    def visit(value: Any, *, in_group_key: bool = False) -> Any:
        if isinstance(value, dict):
            result: dict[str, Any] = {}
            for key, item in value.items():
                if key in datetime_fields and item is not None and isinstance(item, str):
                    result[key] = datetime.fromisoformat(item.replace("Z", "+00:00"))
                elif key in ip_fields and isinstance(item, list):
                    result[key] = [ipaddress.ip_address(address) for address in item]
                elif key in {"src_ip", "dest_ip"} and isinstance(item, str) and not in_group_key:
                    result[key] = ipaddress.ip_address(item)
                elif key == "tags" and isinstance(item, list):
                    result[key] = set(item)
                elif key == "group_key" and isinstance(item, dict):
                    result[key] = visit(item, in_group_key=True)
                else:
                    result[key] = visit(item, in_group_key=in_group_key)
            return result
        if isinstance(value, list):
            return [visit(item, in_group_key=in_group_key) for item in value]
        return value

    return visit(normalized)
