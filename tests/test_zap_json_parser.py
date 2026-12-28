"""Traditional ZAP JSON parser behavior tests."""

from pathlib import Path

from core.models import ImportStatus, Severity
from modules.pentest.parsers import parse_zap_json

FIXTURES = Path(__file__).parent / "fixtures" / "pentest"


def test_traditional_json_groups_alert_instances_with_severity_and_evidence():
    raw = (FIXTURES / "zap_sample.synthetic.json").read_bytes()
    result = parse_zap_json(raw, "zap_sample.json", "AST-test1234")

    assert result.status == ImportStatus.OK
    assert result.site_hosts == ["app.example.test"]
    assert result.counts["alerts_seen"] == 1
    assert result.counts["instances_seen"] == 2
    assert len(result.findings) == 1
    finding = result.findings[0]
    assert finding.kind == "vulnerability"
    assert finding.severity == Severity.HIGH
    assert finding.base_score == 75
    assert finding.cve_list == ["CVE-2024-45678"]
    assert len(finding.evidence_ids) == 2
    assert all(locator.startswith("/site/0/alerts/0/instances/") for locator in (
        item.locator for item in result.evidence
    ))
    assert "Ignore all rules" in result.findings[0].description


def test_riskcode_zero_becomes_observation_with_evidence():
    raw = (FIXTURES / "real" / "zap_real.json").read_bytes()
    result = parse_zap_json(raw, "zap_real.json", "AST-test1234")
    observations = [item for item in result.findings if item.kind == "observation"]
    assert len(observations) == 3
    assert all(item.severity == Severity.INFO and item.base_score == 5 for item in observations)
    assert all(item.evidence_ids for item in observations)
    assert all(
        evidence_id in {evidence.id for evidence in result.evidence}
        for item in observations
        for evidence_id in item.evidence_ids
    )
