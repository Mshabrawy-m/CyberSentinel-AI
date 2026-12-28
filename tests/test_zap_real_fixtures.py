"""Regression coverage for real-format ZAP 2.17.1 JSON and XML exports."""

from __future__ import annotations

import json
import re
from collections import Counter
from pathlib import Path

from core.models import FindingKind, ImportStatus, Severity
from modules.pentest.parsers import parse_zap_json, parse_zap_xml

FIXTURES = Path(__file__).parent / "fixtures" / "pentest" / "real"
ASSET_ID = "AST-test1234"
_LOCAL_MARKERS = re.compile(
    r"(?:[A-Za-z]:\\Users\\|[A-Za-z]:\\zap\\|E:\\Graduation Projects\\CyberSentinel AI)",
    re.IGNORECASE,
)


def _parse_both():
    json_bytes = (FIXTURES / "zap_real.json").read_bytes()
    xml_bytes = (FIXTURES / "zap_real.xml").read_bytes()
    return (
        json_bytes,
        xml_bytes,
        parse_zap_json(json_bytes, "zap_real.json", ASSET_ID),
        parse_zap_xml(xml_bytes, "zap_real.xml", ASSET_ID),
    )


def test_real_zap_reports_parse_without_errors_and_match_counts():
    json_bytes, xml_bytes, json_result, xml_result = _parse_both()

    assert 0 < len(json_bytes) <= 20 * 1024 * 1024
    assert 0 < len(xml_bytes) <= 20 * 1024 * 1024
    for result in (json_result, xml_result):
        assert result.status == ImportStatus.OK
        assert result.errors == []
        assert result.site_hosts == ["127.0.0.1"]
        assert result.counts["hosts"] == 1
        assert result.counts["alerts_seen"] == 15
        assert result.counts["instances_seen"] == 52
        assert result.counts["records_seen"] == 15
        assert result.counts["findings"] == 15
        assert result.counts["evidence"] == 52
        assert result.counts["skipped"] == 0
        assert len(result.findings) == 15
        assert Counter(item.kind for item in result.findings) == {
            FindingKind.VULNERABILITY: 12,
            FindingKind.OBSERVATION: 3,
        }
        assert len(result.evidence) == 52


def test_real_zap_findings_and_evidence_retain_source_fields():
    _, _, json_result, xml_result = _parse_both()
    by_title = {item.title: item for item in json_result.findings}

    csrf = by_title["Absence of Anti-CSRF Tokens"]
    assert csrf.severity == Severity.MEDIUM
    assert csrf.base_score == 50
    assert csrf.cwe_list == ["CWE-352"]
    assert "http://127.0.0.1:8000/login" in (csrf.uri or "")
    assert csrf.solution

    apache = by_title["Apache HTTP Server Version with Known Vulnerabilities"]
    assert apache.severity == Severity.HIGH
    assert apache.base_score == 75
    assert apache.cwe_list == ["CWE-1395"]
    apache_excerpts = [
        item.excerpt or "" for item in json_result.evidence if item.id in apache.evidence_ids
    ]
    assert any("Apache/2.2.8" in excerpt for excerpt in apache_excerpts)
    assert xml_result.counts["findings"] == 15
    assert Counter(item.kind for item in xml_result.findings) == Counter(
        item.kind for item in json_result.findings
    )

    assert all(len(item.description or "") <= 4096 for item in json_result.findings)
    assert all(len(item.excerpt or "") <= 4096 for item in json_result.evidence)

    raw = json.loads((FIXTURES / "zap_real.json").read_bytes())
    raw_alerts = [alert for site in raw["site"] for alert in site["alerts"]]
    excerpts = "".join(item.excerpt or "" for item in json_result.evidence)
    descriptions = "\n".join(item.description or "" for item in json_result.findings)
    for alert in raw_alerts:
        for field in ("pluginid", "alert", "riskcode", "confidence", "cweid", "wascid"):
            assert json.dumps(str(alert.get(field, "")), ensure_ascii=False) in excerpts
        assert str(alert.get("desc", ""))[:200] in descriptions
        if alert.get("solution"):
            assert "Solution:" in descriptions
        if alert.get("reference"):
            assert "Reference:" in descriptions
    for instance in (inst for alert in raw_alerts for inst in alert["instances"]):
        for field in ("uri", "method", "param", "attack", "evidence"):
            assert json.dumps(str(instance.get(field, "")), ensure_ascii=False) in excerpts


def test_real_zap_json_and_xml_are_equivalent_and_contain_no_local_paths():
    json_bytes, xml_bytes, json_result, xml_result = _parse_both()

    assert not _LOCAL_MARKERS.search(json_bytes.decode("utf-8"))
    assert not _LOCAL_MARKERS.search(xml_bytes.decode("utf-8"))
    assert len(json_result.findings) == len(xml_result.findings)
    assert sorted(f.dedup_key for f in json_result.findings) == sorted(
        f.dedup_key for f in xml_result.findings
    )
    assert Counter(str(f.severity) for f in json_result.findings) == Counter(
        str(f.severity) for f in xml_result.findings
    )
    def _key(f):
        return (
            f.dedup_key, f.title, f.description, str(f.kind), str(f.severity),
            f.base_score, tuple(f.cwe_list),
        )

    assert sorted(_key(f) for f in json_result.findings) == sorted(
        _key(f) for f in xml_result.findings
    )
