"""Controlled vocabulary used by the domain models."""

from enum import StrEnum


class Criticality(StrEnum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class Severity(StrEnum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class FindingKind(StrEnum):
    VULNERABILITY = "vulnerability"
    EXPOSURE = "exposure"
    OBSERVATION = "observation"


class FindingStatus(StrEnum):
    OPEN = "open"
    IN_REVIEW = "in_review"
    REMEDIATED = "remediated"
    ACCEPTED_RISK = "accepted_risk"
    FALSE_POSITIVE = "false_positive"


class AlertStatus(StrEnum):
    NEW = "new"
    TRIAGED = "triaged"
    ESCALATED = "escalated"
    FALSE_POSITIVE = "false_positive"
    CLOSED = "closed"


class IncidentStatus(StrEnum):
    OPEN = "open"
    INVESTIGATING = "investigating"
    CONTAINED = "contained"
    RESOLVED = "resolved"
    FALSE_POSITIVE = "false_positive"


class CorrelationState(StrEnum):
    NO_RELATED_EVIDENCE = "no_related_evidence"
    POTENTIALLY_RELATED = "potentially_related"
    CORROBORATED = "corroborated"
    CONFIRMED = "confirmed"


class AgentRunStatus(StrEnum):
    STARTED = "started"
    COMPLETED = "completed"
    FAILED = "failed"


class AgentReviewStatus(StrEnum):
    PENDING = "pending"
    ACCEPTED = "accepted"
    EDITED = "edited"
    REJECTED = "rejected"


class ImportStatus(StrEnum):
    OK = "ok"
    PARTIAL = "partial"
    REJECTED = "rejected"


class LogImportFormat(StrEnum):
    CLF = "clf"
    CSV = "csv"
    JSON = "json"
    NDJSON = "ndjson"


class LogSourceType(StrEnum):
    WEB_ACCESS = "web_access"
    AUTH = "auth"
    ERROR_DB = "error_db"
    FIREWALL = "firewall"


class GenericImportFormat(StrEnum):
    CSV = "generic_csv"
    JSON = "generic_json"
