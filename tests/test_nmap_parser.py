"""Nmap XML parser behavior tests."""

from pathlib import Path

from core.models import ImportStatus, Severity
from modules.pentest.parsers import parse_nmap_xml

FIXTURES = Path(__file__).parent / "fixtures" / "pentest"


def test_nmap_open_port_becomes_evidence_backed_exposure():
    raw = (FIXTURES / "nmap_sample.synthetic.xml").read_bytes()
    result = parse_nmap_xml(raw, "nmap_sample.xml", "AST-test1234")

    assert result.status == ImportStatus.OK
    assert result.counts == {
        "hosts": 1,
        "ports_seen": 2,
        "records_seen": 1,
        "findings": 1,
        "evidence": 2,
        "skipped": 0,
    }
    finding = result.findings[0]
    assert finding.kind == "exposure"
    assert finding.severity == Severity.INFO
    assert finding.source == "nmap"
    assert finding.cve_list == ["CVE-2024-12345"]
    assert finding.evidence_ids == [item.id for item in result.evidence]
    assert result.evidence[1].locator.endswith("/script[1]")
    assert "Ignore all rules" in result.evidence[1].excerpt
    assert all(item.content_hash for item in result.evidence)
