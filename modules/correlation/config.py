"""Validated scoring settings and reviewed finding-to-rule mappings."""

from pathlib import Path

import yaml
from pydantic import BaseModel, ConfigDict, Field, model_validator

from modules.detection.loader import load_rules

ROOT = Path(__file__).parents[2]
CONFIG_PATH = ROOT / "config" / "correlation.yaml"
CLASSES_PATH = ROOT / "config" / "correlation_classes.yaml"


class StrictConfig(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, frozen=True)


class Caps(StrictConfig):
    time: int = Field(gt=0, le=20)
    indicators: int = Field(gt=0, le=25)
    pattern: int = Field(gt=0, le=25)
    independent_sources: int = Field(gt=0, le=20)
    penalty: int = Field(ge=-20, lt=0)


class Points(StrictConfig):
    in_window: int = Field(gt=0)
    burst: int = Field(gt=0)
    repeated_source: int = Field(gt=0)
    source_in_alert: int = Field(gt=0)
    matching_uri: int = Field(gt=0)
    matching_class: int = Field(gt=0)
    repeated_pattern: int = Field(gt=0)
    sequence: int = Field(gt=0)
    one_source: int = Field(gt=0)
    two_sources: int = Field(gt=0)
    three_sources: int = Field(gt=0)
    weak_penalty: int = Field(lt=0)


class Thresholds(StrictConfig):
    potentially_related: int = Field(gt=0)
    corroborated: int = Field(gt=0)
    confirmed: int = Field(ge=80, le=90)
    minimum_independent_sources: int = Field(ge=2, le=4)

    @model_validator(mode="after")
    def ordered(self) -> "Thresholds":
        if not self.potentially_related < self.corroborated < self.confirmed:
            raise ValueError("Correlation thresholds must be strictly increasing.")
        return self


class CorrelationConfig(StrictConfig):
    version: int = Field(ge=1, le=1)
    window_days: int = Field(ge=1, le=365)
    burst_minutes: int = Field(ge=1, le=60)
    caps: Caps
    points: Points
    thresholds: Thresholds

    @model_validator(mode="after")
    def caps_match_points(self) -> "CorrelationConfig":
        p, c = self.points, self.caps
        if (
            p.in_window + p.burst != c.time
            or p.repeated_source + p.source_in_alert + p.matching_uri != c.indicators
            or p.matching_class + p.repeated_pattern + p.sequence != c.pattern
            or not p.one_source < p.two_sources < p.three_sources == c.independent_sources
            or p.weak_penalty != c.penalty
            or c.time + c.indicators + c.pattern + c.independent_sources != 90
            or self.thresholds.confirmed > 90
        ):
            raise ValueError("Correlation component points and caps do not agree.")
        return self


class ClassMapping(StrictConfig):
    id: str = Field(min_length=1, max_length=80)
    cwe_ids: list[str] = Field(min_length=1)
    terms: list[str] = Field(min_length=1)
    rule_ids: list[str] = Field(min_length=1)


class ClassMappings(StrictConfig):
    classes: list[ClassMapping] = Field(min_length=1)

    @model_validator(mode="after")
    def unique_ids(self) -> "ClassMappings":
        if len({item.id for item in self.classes}) != len(self.classes):
            raise ValueError("Correlation class IDs must be unique.")
        return self


def load_config(path: Path = CONFIG_PATH) -> CorrelationConfig:
    return CorrelationConfig.model_validate(yaml.safe_load(path.read_text(encoding="utf-8")))


def load_classes(path: Path = CLASSES_PATH) -> ClassMappings:
    mappings = ClassMappings.model_validate(yaml.safe_load(path.read_text(encoding="utf-8")))
    known = {rule.id for rule in load_rules(ROOT / "data" / "rules")}
    missing = {rule for item in mappings.classes for rule in item.rule_ids} - known
    if missing:
        raise ValueError(f"Unknown correlation rule IDs: {', '.join(sorted(missing))}")
    return mappings
