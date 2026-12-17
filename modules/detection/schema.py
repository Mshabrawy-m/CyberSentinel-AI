"""Strict schema for the deterministic YAML detection rules."""

import re
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

from core.models import Severity

_FIELD_NAMES = {
    "action",
    "dest_ip",
    "dest_port",
    "method",
    "outcome",
    "protocol",
    "query",
    "src_ip",
    "src_port",
    "status",
    "uri",
    "ua",
    "user",
}
_UNSAFE_REGEX = re.compile(r"\([^)]*[+*][^)]*\)[+*{]")


class StrictRuleModel(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)


class RuleThreshold(StrictRuleModel):
    count: int = Field(ge=1, le=100_000)
    window: str = Field(pattern=r"^\d+[smhd]$")
    group_by: list[str] = Field(min_length=1)
    severity_if_met: Severity = Field(strict=False)
    distinct_field: str | None = None

    @field_validator("group_by")
    @classmethod
    def valid_group_fields(cls, values: list[str]) -> list[str]:
        if set(values) - _FIELD_NAMES:
            raise ValueError("threshold group_by contains an unsupported event field")
        return values


class SequenceStage(StrictRuleModel):
    filters: dict[str, str | list[str]] = Field(default_factory=dict)
    fields: list[str] = Field(default_factory=list)
    decode_passes: int = Field(default=0, ge=0, le=2)
    regex_any: list[str] = Field(default_factory=list, max_length=20)
    minimum: int = Field(default=1, ge=1, le=100_000)

    @field_validator("fields")
    @classmethod
    def valid_stage_fields(cls, values: list[str]) -> list[str]:
        if set(values) - _FIELD_NAMES:
            raise ValueError("sequence fields contain an unsupported event field")
        return values

    @field_validator("filters")
    @classmethod
    def valid_stage_filters(cls, values: dict[str, str | list[str]]) -> dict[str, str | list[str]]:
        if set(values) - _FIELD_NAMES:
            raise ValueError("sequence filters contain an unsupported event field")
        return values

    @field_validator("regex_any")
    @classmethod
    def stage_regexes_are_safe(cls, values: list[str]) -> list[str]:
        return _validate_regexes(values)


class RuleDetection(StrictRuleModel):
    fields: list[str] = Field(min_length=1)
    decode_passes: int = Field(default=0, ge=0, le=2)
    regex_any: list[str] = Field(default_factory=list, max_length=20)
    filters: dict[str, str | list[str]] = Field(default_factory=dict)
    threshold: RuleThreshold | None = None
    severity_escalations: list[RuleThreshold] = Field(default_factory=list, max_length=4)
    sequence: list[SequenceStage] = Field(default_factory=list, max_length=4)
    use_project_admin_paths: bool = False

    @field_validator("fields")
    @classmethod
    def valid_fields(cls, values: list[str]) -> list[str]:
        if set(values) - _FIELD_NAMES:
            raise ValueError("detection fields contain an unsupported event field")
        return values

    @field_validator("filters")
    @classmethod
    def valid_filter_fields(cls, values: dict[str, str | list[str]]) -> dict[str, str | list[str]]:
        if set(values) - _FIELD_NAMES:
            raise ValueError("detection filters contain an unsupported event field")
        return values

    @field_validator("regex_any")
    @classmethod
    def regexes_are_bounded_and_valid(cls, values: list[str]) -> list[str]:
        return _validate_regexes(values)


def _validate_regexes(values: list[str]) -> list[str]:
    for pattern in values:
        if len(pattern) > 256 or _UNSAFE_REGEX.search(pattern):
            raise ValueError("regex exceeds safety constraints; nested quantifiers are rejected")
        try:
            re.compile(pattern)
        except re.error as exc:
            raise ValueError(f"invalid detection regex: {exc}") from exc
    return values


class DetectionRule(StrictRuleModel):
    id: str = Field(pattern=r"^R\d{3}$")
    name: str = Field(min_length=1, max_length=120)
    version: int = Field(ge=1)
    logsource: Literal["webserver", "auth", "firewall", "any"]
    detection: RuleDetection
    severity: Severity = Field(strict=False)
    attack: list[str] = Field(default_factory=list, max_length=10)
    false_positives: list[str] = Field(default_factory=list, max_length=20)

