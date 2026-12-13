"""Priority score source, criticality multiplier, and cap tests."""

from core.models import Asset, Finding
from modules.vulnerability.priority import calculate_priority


def _finding(*, severity: str = "high", vector: str | None = None) -> Finding:
    return Finding(
        id="FND-test0001",
        asset_id="AST-test0001",
        title="Test finding",
        kind="vulnerability",
        source="zap",
        severity=severity,
        base_score=75,
        cvss_vector=vector,
        evidence_ids=["EVD-test0001"],
        dedup_key="a" * 64,
    )


def _asset(criticality: str) -> Asset:
    return Asset(
        id="AST-test0001",
        project_id="PRJ-test0001",
        name="Test asset",
        type="web",
        criticality=criticality,
    )


def test_priority_uses_cvss_base_and_criticality_then_caps_at_100():
    vector = "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
    high_asset = calculate_priority(_finding(vector=vector), _asset("high"))
    low_asset = calculate_priority(_finding(vector=vector), _asset("low"))
    assert high_asset.base == 98
    assert high_asset.source_of_base == "CVSS v3.1 × 10"
    assert high_asset.multiplier == 1.2
    assert high_asset.result == 100
    assert low_asset.result == 78.4


def test_priority_falls_back_to_severity_map_for_v4_and_caps_multiplier():
    v4_vector = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"
    result = calculate_priority(_finding(severity="high", vector=v4_vector), _asset("critical"))
    assert result.base == 75
    assert result.source_of_base == "ZAP severity map"
    assert result.multiplier == 1.4
    assert result.result == 100
