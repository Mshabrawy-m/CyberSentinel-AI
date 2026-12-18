"""Pydantic schemas for persisted CyberSentinel domain entities."""

from datetime import datetime
from typing import Annotated
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from pydantic import (
    AnyHttpUrl,
    BaseModel,
    ConfigDict,
    Field,
    StringConstraints,
    field_validator,
    model_validator,
)

from core.models.common import StrictIP, ensure_utc, utc_now
from core.models.enums import (
    AgentReviewStatus,
    AgentRunStatus,
    AlertStatus,
    CorrelationState,
    Criticality,
    FindingKind,
    FindingStatus,
    GenericImportFormat,
    ImportStatus,
    IncidentStatus,
    LogImportFormat,
    LogSourceType,
    Severity,
)

Sha256Hex = Annotated[str, StringConstraints(pattern=r"^[0-9a-f]{64}$")]
CveId = Annotated[str, StringConstraints(pattern=r"^CVE-\d{4}-\d{4,}$")]
NonEmptyString = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1)]


class StrictModel(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
        strict=True,
        str_strip_whitespace=True,
        validate_assignment=True,
    )


class Project(StrictModel):
    id: NonEmptyString
    name: NonEmptyString
    description: str = ""
    timezone: NonEmptyString = "UTC"
    analysis_window_days: int = Field(default=7, ge=1, le=365)
    admin_path_prefixes: list[NonEmptyString] = Field(default_factory=lambda: ["/admin"])
    allowed_hours_start: int = Field(default=8, ge=0, le=23)
    allowed_hours_end: int = Field(default=18, ge=0, le=23)
    created_at: datetime = Field(default_factory=utc_now)

    @field_validator("timezone")
    @classmethod
    def timezone_must_be_known(cls, value: str) -> str:
        try:
            ZoneInfo(value)
        except (ZoneInfoNotFoundError, ValueError) as exc:
            raise ValueError("timezone must be a recognized IANA timezone") from exc
        return value

    @field_validator("created_at")
    @classmethod
    def created_at_must_be_utc(cls, value: datetime) -> datetime:
        return ensure_utc(value)


class Asset(StrictModel):
    id: NonEmptyString
    project_id: NonEmptyString
    name: NonEmptyString
    type: NonEmptyString
    ips: list[StrictIP] = Field(default_factory=list)
    hostnames: list[NonEmptyString] = Field(default_factory=list)
    base_url: AnyHttpUrl | None = None
    criticality: Criticality = Field(strict=False)
    in_scope: bool = False
    authorization_note: NonEmptyString | None = None
    tester_ips: list[StrictIP] = Field(default_factory=list)

    @model_validator(mode="after")
    def in_scope_requires_authorization_note(self) -> "Asset":
        if self.in_scope and not self.authorization_note:
            raise ValueError("in-scope assets require an authorization note")
        return self


class Evidence(StrictModel):
    id: NonEmptyString
    source_id: NonEmptyString | None = None
    source_file: NonEmptyString
    content_hash: Sha256Hex
    locator: NonEmptyString
    excerpt: str | None = Field(default=None, max_length=8192)


class Finding(StrictModel):
    id: NonEmptyString
    asset_id: NonEmptyString
    title: NonEmptyString
    description: str = ""
    solution: str | None = None
    kind: FindingKind = Field(strict=False)
    source: NonEmptyString
    severity: Severity = Field(strict=False)
    base_score: float = Field(ge=0, le=100)
    cvss_vector: NonEmptyString | None = None
    cve_list: list[CveId] = Field(default_factory=list)
    cwe_list: list[NonEmptyString] = Field(default_factory=list)
    uri: str | None = None
    related_finding_ids: list[NonEmptyString] = Field(default_factory=list)
    evidence_ids: list[NonEmptyString] = Field(min_length=1)
    dedup_key: Sha256Hex
    status: FindingStatus = Field(default=FindingStatus.OPEN, strict=False)
    scan_at: datetime | None = None

    @field_validator("scan_at")
    @classmethod
    def scan_time_must_be_utc(cls, value: datetime | None) -> datetime | None:
        return ensure_utc(value) if value is not None else None


class SecurityEvent(StrictModel):
    id: NonEmptyString
    project_id: NonEmptyString | None = None
    asset_id: NonEmptyString | None = None
    ts: datetime
    original_ts: datetime | None = None
    tz_assumed: bool = False
    year_assumed: bool = False
    src_ip: StrictIP | None = None
    dest_ip: StrictIP | None = None
    user: str | None = None
    method: str | None = None
    uri: str | None = None
    query: str | None = None
    protocol: str | None = None
    status: int | None = Field(default=None, ge=100, le=599)
    response_size: int | None = Field(default=None, ge=0)
    referrer: str | None = None
    src_port: int | None = Field(default=None, ge=1, le=65535)
    dest_port: int | None = Field(default=None, ge=1, le=65535)
    ua: str | None = None
    action: str | None = None
    outcome: str | None = None
    source_id: NonEmptyString
    source_type: LogSourceType | None = Field(default=None, strict=False)
    dedup_key: Sha256Hex | None = None
    tags: set[NonEmptyString] = Field(default_factory=set)

    @field_validator("ts")
    @classmethod
    def timestamp_must_be_utc(cls, value: datetime) -> datetime:
        return ensure_utc(value)

    @model_validator(mode="after")
    def naive_original_timestamp_must_be_flagged(self) -> "SecurityEvent":
        if self.original_ts is not None:
            is_naive = self.original_ts.tzinfo is None or self.original_ts.utcoffset() is None
            if is_naive and not self.tz_assumed:
                raise ValueError("naive original_ts requires tz_assumed=True")
        return self

    @property
    def assessment_activity(self) -> bool:
        """Expose the ingest tag as a scalar for columnar rule execution."""
        return "assessment_activity" in self.tags


class Alert(StrictModel):
    id: NonEmptyString
    rule_id: NonEmptyString
    rule_version: NonEmptyString
    asset_id: NonEmptyString | None = None
    src_ip: StrictIP | None = None
    event_ids: list[NonEmptyString] = Field(min_length=1, max_length=200)
    evidence_ids: list[NonEmptyString] = Field(min_length=1)
    severity: Severity = Field(strict=False)
    total_count: int = Field(default=1, ge=1)
    window_start: datetime = Field(default_factory=utc_now)
    window_end: datetime = Field(default_factory=utc_now)
    group_key: dict[str, str] = Field(default_factory=dict)
    status: AlertStatus = Field(default=AlertStatus.NEW, strict=False)

    @field_validator("window_start", "window_end")
    @classmethod
    def alert_window_times_must_be_utc(cls, value: datetime) -> datetime:
        return ensure_utc(value)

    @model_validator(mode="after")
    def window_must_be_ordered(self) -> "Alert":
        if self.window_end < self.window_start:
            raise ValueError("alert window_end must be at or after window_start")
        return self


class IncidentNote(StrictModel):
    id: NonEmptyString
    actor: NonEmptyString
    body: str = Field(min_length=1, max_length=1000)
    created_at: datetime = Field(default_factory=utc_now)

    @field_validator("created_at")
    @classmethod
    def created_at_must_be_utc(cls, value: datetime) -> datetime:
        return ensure_utc(value)


class Incident(StrictModel):
    id: NonEmptyString
    title: NonEmptyString
    severity: Severity = Field(strict=False)
    status: IncidentStatus = Field(default=IncidentStatus.OPEN, strict=False)
    created_at: datetime = Field(default_factory=utc_now)
    alert_ids: list[NonEmptyString] = Field(default_factory=list)
    alert_group_id: NonEmptyString | None = None
    asset_id: NonEmptyString | None = None
    finding_ids: list[NonEmptyString] = Field(default_factory=list)
    notes: list[IncidentNote] = Field(default_factory=list)

    @field_validator("created_at")
    @classmethod
    def created_at_must_be_utc(cls, value: datetime) -> datetime:
        return ensure_utc(value)


class CorrelationScore(StrictModel):
    time: int = Field(ge=0, le=20)
    indicators: int = Field(ge=0, le=25)
    pattern: int = Field(ge=0, le=25)
    independent_sources: int = Field(ge=0, le=20)
    penalty: int = Field(ge=-20, le=0)

    @property
    def total(self) -> int:
        return self.time + self.indicators + self.pattern + self.independent_sources + self.penalty


class Correlation(StrictModel):
    id: NonEmptyString
    finding_id: NonEmptyString
    event_ids: list[NonEmptyString] = Field(default_factory=list)
    state: CorrelationState = Field(strict=False)
    score: int = Field(ge=0, le=100)
    score_breakdown: CorrelationScore
    known: list[str] = Field(default_factory=list)
    unknown: list[str] = Field(default_factory=list)
    not_proven: list[str] = Field(default_factory=list)
    evidence_ids: list[NonEmptyString] = Field(min_length=1)
    analyst_approved: bool = False
    matched_event_count: int = Field(default=0, ge=0)
    independent_source_count: int = Field(default=0, ge=0, le=4)
    direct_indicator: bool = False
    component_reasons: dict[str, str] = Field(default_factory=dict)

    @model_validator(mode="after")
    def confirmed_state_requires_score_and_approval(self) -> "Correlation":
        if self.state == CorrelationState.CONFIRMED and (
            self.score < 80 or not self.analyst_approved or not self.direct_indicator
        ):
            raise ValueError("confirmed correlation requires score >= 80 and analyst approval")
        return self


class AgentRun(StrictModel):
    id: NonEmptyString
    agent_name: NonEmptyString
    agent_type: NonEmptyString = "base"
    status: AgentRunStatus = Field(strict=False)
    input_ref: NonEmptyString
    target_id: NonEmptyString | None = None
    evidence_ids: list[NonEmptyString] = Field(default_factory=list)
    allowed_actions: list[NonEmptyString] = Field(default_factory=list, max_length=50)
    correlation_state: CorrelationState | None = Field(default=None, strict=False)
    output: str | None = None
    review_status: AgentReviewStatus = Field(default=AgentReviewStatus.PENDING, strict=False)
    reviewed_output: str | None = None
    reviewed_by: NonEmptyString | None = None
    review_note: str | None = Field(default=None, max_length=1000)
    reviewed_at: datetime | None = None
    input_hash: Sha256Hex | None = None
    tool_calls: list[NonEmptyString] = Field(default_factory=list, max_length=6)
    model_name: str = ""
    model_calls: int = Field(default=0, ge=0, le=6)
    input_tokens: int = Field(default=0, ge=0)
    output_tokens: int = Field(default=0, ge=0)
    flags: list[NonEmptyString] = Field(default_factory=list)
    created_at: datetime = Field(default_factory=utc_now)

    @field_validator("created_at")
    @classmethod
    def created_at_must_be_utc(cls, value: datetime) -> datetime:
        return ensure_utc(value)

    @field_validator("reviewed_at")
    @classmethod
    def reviewed_at_must_be_utc(cls, value: datetime | None) -> datetime | None:
        return ensure_utc(value) if value is not None else None

    @model_validator(mode="after")
    def review_fields_match_status(self) -> "AgentRun":
        if self.review_status == AgentReviewStatus.PENDING:
            if any((self.reviewed_output, self.reviewed_by, self.review_note, self.reviewed_at)):
                raise ValueError("pending agent output cannot contain review details")
        elif not all((self.reviewed_by, self.review_note, self.reviewed_at)):
            raise ValueError("reviewed agent output requires reviewer, note, and timestamp")
        if self.review_status == AgentReviewStatus.EDITED and not self.reviewed_output:
            raise ValueError("edited agent output requires reviewed_output")
        return self


class AuditLog(StrictModel):
    id: NonEmptyString
    action: NonEmptyString
    actor: NonEmptyString
    timestamp: datetime = Field(default_factory=utc_now)
    entity_id: NonEmptyString | None = None
    details: dict[str, str] = Field(default_factory=dict)
    imported: bool = False
    verified: bool = False

    @property
    def integrity_status(self) -> str:
        if self.imported and not self.verified:
            return "Imported - unverified"
        return "Verified" if self.verified else "Local"

    @field_validator("timestamp")
    @classmethod
    def timestamp_must_be_utc(cls, value: datetime) -> datetime:
        return ensure_utc(value)


class ImportHistory(StrictModel):
    id: NonEmptyString
    project_id: NonEmptyString
    file_name: NonEmptyString
    file_type: NonEmptyString
    size_bytes: int = Field(ge=0)
    sha256: Sha256Hex
    timestamp: datetime = Field(default_factory=utc_now)
    record_count: int = Field(ge=0)
    status: ImportStatus = Field(strict=False)
    error_summary: str = ""

    @field_validator("timestamp")
    @classmethod
    def timestamp_must_be_utc(cls, value: datetime) -> datetime:
        return ensure_utc(value)


class ImportFieldMapping(StrictModel):
    id: NonEmptyString
    project_id: NonEmptyString
    format: GenericImportFormat = Field(strict=False)
    fields: dict[str, str]
    updated_at: datetime = Field(default_factory=utc_now)

    @model_validator(mode="after")
    def validate_mapping_fields(self) -> "ImportFieldMapping":
        allowed = {"title", "severity", "asset", "description", "cve", "uri", "evidence"}
        required = {"title", "severity", "asset", "evidence"}
        if self.fields.keys() - allowed:
            raise ValueError("field mapping contains an unsupported target field")
        if required - self.fields.keys() or any(not self.fields.get(key) for key in required):
            raise ValueError("title, severity, asset, and evidence mappings are required")
        return self

    @field_validator("updated_at")
    @classmethod
    def updated_at_must_be_utc(cls, value: datetime) -> datetime:
        return ensure_utc(value)


class LogFieldMapping(StrictModel):
    id: NonEmptyString
    project_id: NonEmptyString
    format: LogImportFormat = Field(strict=False)
    fields: dict[str, str]
    updated_at: datetime = Field(default_factory=utc_now)

    @model_validator(mode="after")
    def validate_mapping_fields(self) -> "LogFieldMapping":
        allowed = {
            "ts",
            "src_ip",
            "dest_ip",
            "dest_port",
            "user",
            "method",
            "uri",
            "status",
            "ua",
            "action",
            "outcome",
        }
        if self.fields.keys() - allowed:
            raise ValueError("log field mapping contains an unsupported target field")
        if not self.fields.get("ts"):
            raise ValueError("timestamp field mapping is required")
        return self

    @field_validator("updated_at")
    @classmethod
    def updated_at_must_be_utc(cls, value: datetime) -> datetime:
        return ensure_utc(value)
