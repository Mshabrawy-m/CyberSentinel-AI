"""Identify detection coverage and missing asset-bound log source types."""

from collections.abc import Iterable
from dataclasses import dataclass

import pandas as pd

from core.models import Finding, FindingKind, LogSourceType
from modules.correlation.engine import CorrelationEngine
from modules.detection.loader import load_rules
from modules.detection.schema import DetectionRule

_SOURCE_TYPES = {
    "webserver": LogSourceType.WEB_ACCESS,
    "auth": LogSourceType.AUTH,
    "firewall": LogSourceType.FIREWALL,
    "error_db": LogSourceType.ERROR_DB,
}


@dataclass(frozen=True)
class FindingCoverage:
    finding_id: str
    rule_ids: tuple[str, ...]
    available_sources: tuple[str, ...]
    missing_sources: tuple[str, ...]
    blind_spots: tuple[str, ...]


def analyze_coverage(
    findings: Iterable[Finding],
    events: pd.DataFrame,
    engine: CorrelationEngine | None = None,
    rules: list[DetectionRule] | None = None,
) -> tuple[FindingCoverage, ...]:
    """Compare reviewed rule requirements against sources imported for each asset."""
    if not {"asset_id", "source_type"}.issubset(events.columns):
        raise ValueError("Coverage requires asset_id and source_type columns.")
    engine = engine or CorrelationEngine()
    rules = rules if rules is not None else load_rules("data/rules")
    by_id = {rule.id: rule for rule in rules}
    pairs = events[["asset_id", "source_type"]].dropna().drop_duplicates()
    sources_by_asset: dict[str, set[str]] = {}
    for asset_id, source_type in pairs.itertuples(index=False, name=None):
        sources_by_asset.setdefault(str(asset_id), set()).add(str(source_type))
    rows = []
    for finding in sorted(
        (item for item in findings if item.kind != FindingKind.OBSERVATION),
        key=lambda item: item.id,
    ):
        rule_ids = tuple(sorted(engine.rule_ids_for(finding)))
        available = sources_by_asset.get(finding.asset_id, set())
        required = {
            _SOURCE_TYPES[by_id[rule_id].logsource].value
            for rule_id in rule_ids
            if rule_id in by_id and by_id[rule_id].logsource in _SOURCE_TYPES
        }
        missing = required - available
        blind_spots = [
            f"{finding.title}: no {source.replace('_', ' ')} log source bound to this asset."
            for source in sorted(missing)
        ]
        if not rule_ids:
            blind_spots.append(f"{finding.title}: no reviewed detection rule mapping.")
        rows.append(FindingCoverage(
            finding.id, rule_ids, tuple(sorted(available)), tuple(sorted(missing)),
            tuple(blind_spots),
        ))
    return tuple(rows)
