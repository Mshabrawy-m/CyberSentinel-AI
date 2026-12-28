"""ZAP XML normalization and cross-format equivalence tests."""

from pathlib import Path

from core.models import ImportStatus
from modules.pentest.parsers import parse_zap_json, parse_zap_xml

FIXTURES = Path(__file__).parent / "fixtures" / "pentest"


def test_zap_xml_matches_json_alert_normalization():
    json_result = parse_zap_json(
        (FIXTURES / "zap_sample.synthetic.json").read_bytes(),
        "zap_sample.json",
        "AST-test1234",
    )
    xml_result = parse_zap_xml(
        (FIXTURES / "zap_sample.synthetic.xml").read_bytes(),
        "zap_sample.xml",
        "AST-test1234",
    )

    assert xml_result.status == ImportStatus.OK
    json_finding = json_result.findings[0]
    xml_finding = xml_result.findings[0]
    assert (
        json_finding.id,
        json_finding.dedup_key,
        json_finding.title,
        json_finding.description,
        json_finding.kind,
        json_finding.severity,
        json_finding.base_score,
        json_finding.cve_list,
    ) == (
        xml_finding.id,
        xml_finding.dedup_key,
        xml_finding.title,
        xml_finding.description,
        xml_finding.kind,
        xml_finding.severity,
        xml_finding.base_score,
        xml_finding.cve_list,
    )
    assert len(xml_finding.evidence_ids) == 2
    assert all(
        "/OWASPZAPReport/site[1]/alerts/alertitem[1]" in item.locator
        for item in xml_result.evidence
    )
