"""Regression coverage for the sanitized real Nmap scanme export."""

from pathlib import Path

from defusedxml import ElementTree

from core.models import ImportStatus
from modules.pentest.parsers import parse_nmap_xml

REAL_NMAP = Path(__file__).parent / "fixtures" / "pentest" / "real" / "nmap_real.xml"


def test_sanitized_real_nmap_export_counts_and_fields():
    raw = REAL_NMAP.read_bytes()
    text = raw.decode("utf-8")
    assert all(
        marker not in text.casefold()
        for marker in ("d:\\nmap", "c:\\users", "\\users\\", "/users/", "/home/", "xml-stylesheet")
    )
    root = ElementTree.fromstring(
        raw, forbid_dtd=True, forbid_entities=True, forbid_external=True
    )
    hosts = root.findall("host")
    assert len(hosts) == 1
    assert hosts[0].find("address").get("addr") == "45.33.32.156"
    assert [node.get("name") for node in hosts[0].findall("./hostnames/hostname")] == [
        "scanme.nmap.org", "scanme.nmap.org"
    ]
    ports = hosts[0].findall("./ports/port")
    assert [node.get("portid") for node in ports] == ["22", "80", "9929", "31337"]
    assert [node.find("state").get("state") for node in ports] == ["filtered"] * 4
    assert [node.find("service").get("name") for node in ports] == [
        "ssh", "http", "nping-echo", "Elite"
    ]

    result = parse_nmap_xml(raw, "nmap_real.xml", "AST-real-sample")
    assert result.status == ImportStatus.OK
    assert result.counts == {
        "hosts": 1,
        "ports_seen": 4,
        "records_seen": 0,
        "findings": 0,
        "evidence": 0,
        "skipped": 0,
    }
    assert result.errors == []
    assert result.findings == []


def test_sanitized_local_nmap_open_services():
    path = REAL_NMAP.with_name("nmap_local.xml")
    raw = path.read_bytes()
    text = raw.decode("utf-8").casefold()
    assert all(
        marker not in text
        for marker in ("d:\\nmap", "c:\\users", "\\users\\", "/users/", "/home/", "xml-stylesheet")
    )
    root = ElementTree.fromstring(raw, forbid_dtd=True, forbid_entities=True, forbid_external=True)
    assert len(root.findall("host")) == 1
    ports = root.findall("./host/ports/port")
    assert [port.get("portid") for port in ports] == ["135", "445", "2179", "5432"]
    assert [port.find("state").get("state") for port in ports] == ["open"] * 4
    assert [port.find("service").get("name") for port in ports] == [
        "msrpc", "microsoft-ds", "vmrdp", "postgresql"
    ]
    assert ports[0].find("service").get("product") == "Microsoft Windows RPC"
    assert ports[3].find("service").get("product") == "PostgreSQL DB"
    result = parse_nmap_xml(raw, path.name, "AST-real-sample")
    assert result.status == ImportStatus.OK
    assert result.counts == {
        "hosts": 1, "ports_seen": 4, "records_seen": 4,
        "findings": 4, "evidence": 4, "skipped": 0,
    }
    assert result.errors == []
    assert "PostgreSQL DB" in result.findings[3].description
