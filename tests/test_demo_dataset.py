"""Deterministic synthetic demo data and normal parser loading tests."""

import ipaddress
import json

from core.models import (
    Asset,
    AuditLog,
    Evidence,
    Finding,
    ImportFieldMapping,
    ImportHistory,
    Project,
)
from core.repositories.in_memory import InMemoryRepository
from modules.assets.service import AssetService
from modules.demo.service import DemoDatasetService
from modules.import_history.service import ImportHistoryService
from modules.pentest.parsers import parse_nmap_xml, parse_zap_json
from modules.pentest.service import PentestImportService
from modules.projects.service import ProjectService
from tools.gen_demo_data import build_demo_files


def test_seeded_demo_files_are_byte_identical_bounded_and_labeled():
    generated = build_demo_files(77)
    assert generated == build_demo_files(77)
    assert sum(map(len, generated.values())) < 2 * 1024 * 1024
    event_lines = sum(
        len(generated[name].decode().splitlines()) for name in ("apache_combined.log", "auth.log")
    )
    labels = json.loads(generated["labels.json"])
    assert len(labels["events"]) == event_lines
    assert event_lines <= 20_000
    allowed_networks = [
        ipaddress.ip_network("10.0.0.0/8"),
        ipaddress.ip_network("192.0.2.0/24"),
        ipaddress.ip_network("198.51.100.0/24"),
        ipaddress.ip_network("203.0.113.0/24"),
    ]
    for event in labels["events"]:
        address = ipaddress.ip_address(event["src_ip"])
        assert any(address in network for network in allowed_networks)
        assert event["label"] in {
            "benign",
            "assessment_activity",
            "sqli",
            "brute_force",
            "404_enumeration",
        }
    assert parse_nmap_xml(generated["nmap_demo.xml"], "nmap_demo.xml", "AST-test").findings
    assert parse_zap_json(generated["zap_demo.json"], "zap_demo.json", "AST-test").findings


def test_demo_loader_creates_records_through_crud_and_normal_pentest_parsers():
    projects = InMemoryRepository(Project)
    assets = InMemoryRepository(Asset)
    audit = InMemoryRepository(AuditLog)
    findings = InMemoryRepository(Finding)
    evidence = InMemoryRepository(Evidence)
    history = InMemoryRepository(ImportHistory)
    mappings = InMemoryRepository(ImportFieldMapping)
    project_service = ProjectService(projects, assets, audit)
    asset_service = AssetService(projects, assets, audit)
    pentest_service = PentestImportService(
        projects=projects,
        assets=assets,
        findings=findings,
        evidence=evidence,
        audit=audit,
        import_history=ImportHistoryService(history),
        field_mappings=mappings,
    )
    loaded = DemoDatasetService(project_service, asset_service, pentest_service).load(seed=21)
    assert loaded.project.description.startswith("Clearly labeled synthetic")
    assert [str(address) for address in loaded.asset.tester_ips] == ["10.99.0.5"]
    assert {finding.source for finding in findings.list()} == {"nmap", "zap"}
    assert len(history.list()) == 2
    assert len(evidence.list()) >= 2
    assert loaded.finding_count == 2


def test_projects_page_loads_demo_via_action():
    from streamlit.testing.v1 import AppTest

    app = AppTest.from_file("../app.py").run(timeout=10)
    app.switch_page("ui/pages/projects.py").run(timeout=10)
    next(button for button in app.button if button.label == "Load demo dataset").click().run(
        timeout=10
    )
    assert not app.exception
    assert any(
        "clearly labeled synthetic demo data" in item.value.lower() for item in app.success
    ), {
        "success": [item.value for item in app.success],
        "errors": [item.value for item in app.error],
    }
    app.switch_page("ui/pages/assets.py").run(timeout=10)
    assert not app.exception
    assert any("Synthetic demo web application" in str(frame.value) for frame in app.dataframe)
