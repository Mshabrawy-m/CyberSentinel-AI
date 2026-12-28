"""Coverage distinguishes missing source types from other assets' logs."""

import pandas as pd

from core.models import Finding
from modules.correlation.coverage import analyze_coverage


def test_coverage_reports_rules_and_missing_asset_sources():
    finding = Finding(
        id="FND-12345678", asset_id="AST-12345678", title="SQL injection",
        kind="vulnerability", source="zap", severity="high", base_score=75.0,
        cwe_list=["89"], evidence_ids=["EVD-12345678"], dedup_key="a" * 64,
    )
    events = pd.DataFrame([
        {"asset_id": "AST-87654321", "source_type": "web_access"},
        {"asset_id": finding.asset_id, "source_type": "auth"},
    ])
    row = analyze_coverage([finding], events)[0]
    assert row.rule_ids == ("R004", "R005")
    assert row.missing_sources == ("web_access",)
    assert "no web access log source" in row.blind_spots[0]
    events.loc[len(events)] = [finding.asset_id, "web_access"]
    assert analyze_coverage([finding], events)[0].blind_spots == ()


def test_observations_are_not_counted_as_vulnerabilities_in_coverage():
    observation = Finding(
        id="FND-obs00001", asset_id="AST-12345678", title="Authentication Request Identified",
        kind="observation", source="zap", severity="info", base_score=5.0,
        cwe_list=["89"], evidence_ids=["EVD-obs00001"], dedup_key="b" * 64,
    )
    events = pd.DataFrame([{"asset_id": observation.asset_id, "source_type": "auth"}])
    assert analyze_coverage([observation], events) == ()
