"""Strict loading and validation for the bundled Enterprise ATT&CK subset."""

from __future__ import annotations

import json
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path
from typing import Literal

import streamlit as st
import yaml
from pydantic import AnyHttpUrl, BaseModel, ConfigDict, Field, model_validator

from core.models import Alert, Finding
from modules.detection.loader import load_rules
from modules.detection.schema import DetectionRule

ROOT = Path(__file__).parents[2]
DEFAULT_SUBSET = ROOT / "data" / "mitre" / "attack_subset.json"
DEFAULT_RULES = ROOT / "data" / "rules"
DEFAULT_CLASSES = ROOT / "data" / "mitre" / "vulnerability_classes.yaml"


class StrictMitreModel(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True, str_strip_whitespace=True)


class MitreTechnique(StrictMitreModel):
    id: str = Field(pattern=r"^T\d{4}(?:\.\d{3})?$")
    name: str = Field(min_length=1, max_length=200)
    tactics: list[str] = Field(default_factory=list)
    description: str = Field(max_length=300)
    url: AnyHttpUrl


class MitreTactic(StrictMitreModel):
    id: str = Field(pattern=r"^TA\d{4}$")
    name: str = Field(min_length=1, max_length=200)
    description: str = Field(max_length=300)
    url: AnyHttpUrl


class AttackSubset(StrictMitreModel):
    attack_version: str = Field(min_length=1, max_length=40)
    source_url: AnyHttpUrl
    tactics: list[MitreTactic] = Field(min_length=1)
    techniques: list[MitreTechnique] = Field(min_length=1)

    @model_validator(mode="after")
    def ids_are_unique_and_tactics_resolve(self) -> "AttackSubset":
        technique_ids = [item.id for item in self.techniques]
        tactic_ids = {item.id for item in self.tactics}
        if len(technique_ids) != len(set(technique_ids)):
            raise ValueError("ATT&CK technique IDs must be unique.")
        if len(tactic_ids) != len(self.tactics):
            raise ValueError("ATT&CK tactic IDs must be unique.")
        if any(set(item.tactics) - tactic_ids for item in self.techniques):
            raise ValueError("A technique references a tactic missing from the subset.")
        return self


class VulnerabilityClass(StrictMitreModel):
    id: str = Field(min_length=1, max_length=80)
    cwe_ids: list[str] = Field(default_factory=list)
    terms: list[str] = Field(default_factory=list)
    attack_id: str = Field(pattern=r"^T\d{4}(?:\.\d{3})?$")


@dataclass(frozen=True)
class CoverageRow:
    technique: MitreTechnique
    status: Literal["covered", "not covered", "not applicable"]
    rule_ids: tuple[str, ...]
    finding_ids: tuple[str, ...]
    alert_ids: tuple[str, ...]


@dataclass(frozen=True)
class CoverageMatrix:
    rows: tuple[CoverageRow, ...]
    covered: int
    not_covered: int
    not_applicable: int

    @property
    def total(self) -> int:
        return len(self.rows)


class MitreMappingService:
    """Associate loaded rule metadata and narrowly reviewed finding classes."""

    def __init__(
        self,
        subset: AttackSubset,
        rules: list[DetectionRule],
        vulnerability_classes: list[VulnerabilityClass],
    ) -> None:
        self.subset = subset
        self.rules = tuple(rules)
        self.vulnerability_classes = tuple(vulnerability_classes)
        self.techniques = {item.id: item for item in subset.techniques}
        self.tactics = {item.id: item for item in subset.tactics}
        self.rules_by_technique: dict[str, tuple[DetectionRule, ...]] = {
            technique_id: tuple(
                rule for rule in self.rules if technique_id in rule.attack
            )
            for technique_id in self.techniques
        }
        self.validate_references()

    def validate_references(self) -> None:
        known = set(self.techniques)
        unknown_rules = {
            technique_id for rule in self.rules for technique_id in rule.attack
            if technique_id not in known
        }
        unknown_classes = {
            item.attack_id for item in self.vulnerability_classes if item.attack_id not in known
        }
        if unknown_rules:
            raise ValueError(
                "Detection rules reference technique IDs missing from the ATT&CK subset: "
                + ", ".join(sorted(unknown_rules))
            )
        if unknown_classes:
            raise ValueError(
                "Vulnerability classes reference technique IDs missing from the ATT&CK subset: "
                + ", ".join(sorted(unknown_classes))
            )

    def techniques_for_finding(self, finding: Finding) -> tuple[str, ...]:
        description = f"{finding.title} {finding.description}".casefold()
        cwe_values = {
            str(value).upper().removeprefix("CWE-").strip() for value in finding.cwe_list
        }
        return tuple(
            sorted(
                {
                    mapping.attack_id
                    for mapping in self.vulnerability_classes
                    if cwe_values.intersection(mapping.cwe_ids)
                    or any(term.casefold() in description for term in mapping.terms)
                }
            )
        )

    def search(self, query: str = "") -> tuple[MitreTechnique, ...]:
        """Search a technique's ATT&CK ID, name, tactic ID, or tactic name."""
        needle = query.strip().casefold()
        found = []
        for technique in self.subset.techniques:
            tactic_values = [
                value
                for tactic_id in technique.tactics
                for value in (
                    tactic_id,
                    self.tactics[tactic_id].name,
                )
            ]
            searchable = " ".join((technique.id, technique.name, *tactic_values)).casefold()
            if not needle or needle in searchable:
                found.append(technique)
        return tuple(sorted(found, key=lambda item: (item.name.casefold(), item.id)))

    def coverage_matrix(
        self, findings: Iterable[Finding], alerts: Iterable[Alert]
    ) -> CoverageMatrix:
        """Compare loaded-rule technique mappings with techniques in imported records."""
        rule_ids_by_technique: dict[str, set[str]] = {}
        for rule in self.rules:
            for technique_id in rule.attack:
                rule_ids_by_technique.setdefault(technique_id, set()).add(rule.id)
        finding_ids_by_technique: dict[str, set[str]] = {}
        for finding in findings:
            for technique_id in self.techniques_for_finding(finding):
                if technique_id in self.techniques:
                    finding_ids_by_technique.setdefault(technique_id, set()).add(finding.id)
        alert_ids_by_technique: dict[str, set[str]] = {}
        rules_by_id = {rule.id: rule for rule in self.rules}
        for alert in alerts:
            rule = rules_by_id.get(alert.rule_id)
            if rule is None:
                continue
            for technique_id in rule.attack:
                alert_ids_by_technique.setdefault(technique_id, set()).add(alert.id)

        rows = []
        for technique in self.subset.techniques:
            rule_ids = tuple(sorted(rule_ids_by_technique.get(technique.id, set())))
            finding_ids = tuple(sorted(finding_ids_by_technique.get(technique.id, set())))
            alert_ids = tuple(sorted(alert_ids_by_technique.get(technique.id, set())))
            relevant = bool(finding_ids or alert_ids)
            status: Literal["covered", "not covered", "not applicable"]
            if not relevant:
                status = "not applicable"
            elif rule_ids:
                status = "covered"
            else:
                status = "not covered"
            rows.append(CoverageRow(technique, status, rule_ids, finding_ids, alert_ids))
        return CoverageMatrix(
            rows=tuple(rows),
            covered=sum(row.status == "covered" for row in rows),
            not_covered=sum(row.status == "not covered" for row in rows),
            not_applicable=sum(row.status == "not applicable" for row in rows),
        )


def read_attack_subset(path: Path = DEFAULT_SUBSET) -> AttackSubset:
    """Load the shipped compact JSON subset and validate its complete schema."""
    if path.stat().st_size >= 1_000_000:
        raise ValueError("ATT&CK subset must remain below 1 MB.")
    payload = json.loads(path.read_text(encoding="utf-8"))
    return AttackSubset.model_validate(payload)


def read_vulnerability_classes(
    path: Path = DEFAULT_CLASSES,
) -> list[VulnerabilityClass]:
    payload = yaml.safe_load(path.read_text(encoding="utf-8"))
    if not isinstance(payload, dict) or set(payload) != {"classes"}:
        raise ValueError("Vulnerability class YAML must contain only a classes list.")
    rows = payload["classes"]
    if not isinstance(rows, list):
        raise ValueError("Vulnerability class mappings must be a list.")
    return [VulnerabilityClass.model_validate(row) for row in rows]


@st.cache_resource(max_entries=1, show_spinner=False)
def load_attack_subset(path: str = str(DEFAULT_SUBSET)) -> AttackSubset:
    """Cache the immutable typed subset for this app process."""
    return read_attack_subset(Path(path))


@st.cache_resource(max_entries=1, show_spinner=False)
def load_mitre_service(
    subset_path: str = str(DEFAULT_SUBSET),
    rules_path: str = str(DEFAULT_RULES),
    classes_path: str = str(DEFAULT_CLASSES),
) -> MitreMappingService:
    """Cache a service after validating every loaded rule and class reference."""
    return MitreMappingService(
        load_attack_subset(subset_path),
        load_rules(rules_path),
        read_vulnerability_classes(Path(classes_path)),
    )
