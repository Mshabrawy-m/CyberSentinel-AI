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
    LogFieldMapping,
    Project,
    SecurityEvent,
)
from core.repositories.in_memory import InMemoryRepository
from modules.assets.service import AssetService
from modules.demo.service import DemoDatasetService
from modules.import_history.service import ImportHistoryService
from modules.pentest.parsers import parse_nmap_xml, parse_zap_json
from modules.pentest.service import PentestImportService
from modules.projects.service import ProjectService
from modules.soc.event_store import EventStore
from modules.soc.parsers import parse_auth_log, parse_clf_logs, parse_tabular_logs
from modules.soc.service import SocLogService
from tools.gen_demo_data import build_demo_files


def test_seeded_demo_files_are_byte_identical_bounded_and_labeled():
    generated = build_demo_files(77)
    assert generated == build_demo_files(77)
    assert sum(map(len, generated.values())) < 2 * 1024 * 1024
    event_lines = sum(
        len(generated[name].decode().splitlines())
        for name in ("apache_combined.log", "auth.log")
    ) + len(generated["firewall.csv"].decode().splitlines()) - 1
    labels = json.loads(generated["labels.json"])
    assert labels["version"] == 2
    assert len(labels["events"]) == event_lines
    assert event_lines <= 20_000
    assert len(
        [row for row in labels["events"] if row["source"] == "apache_combined.log"
         and row["scenario_id"] == "benign-web-baseline"]
    ) >= 3_000
    assert len(
        [row for row in labels["events"] if row["source"] == "auth.log"
         and row["scenario_id"] == "benign-auth-baseline"]
    ) >= 500
    for rule_id in (f"R{index:03d}" for index in range(1, 13)):
        positive = [
            row for row in labels["events"] if row["scenario_id"] == f"{rule_id}-positive"
        ]
        near_miss = [
            row for row in labels["events"] if row["scenario_id"] == f"{rule_id}-near-miss"
        ]
        assert positive and any(rule_id in row["expected_rules"] for row in positive)
        assert near_miss and all(rule_id not in row["expected_rules"] for row in near_miss)
    allowed_networks = [
        ipaddress.ip_network("10.0.0.0/8"),
        ipaddress.ip_network("192.0.2.0/24"),
        ipaddress.ip_network("198.51.100.0/24"),
        ipaddress.ip_network("203.0.113.0/24"),
    ]
    for event in labels["events"]:
        address = ipaddress.ip_address(event["src_ip"])
        assert any(address in network for network in allowed_networks)
        assert event["label"] in {"benign", "assessment_activity", "attack"}
        assert set(event["expected_rules"]).issubset({f"R{index:03d}" for index in range(1, 13)})
    assert len(generated["apache_combined.log"].decode().splitlines()) >= 3_000
    assert len(generated["auth.log"].decode().splitlines()) >= 500
    assert parse_nmap_xml(generated["nmap_demo.xml"], "nmap_demo.xml", "AST-test").findings
    assert parse_zap_json(generated["zap_demo.json"], "zap_demo.json", "AST-test").findings


def test_all_v2_event_sources_parse_and_match_labels():
    generated = build_demo_files(281)
    label_items = json.loads(generated["labels.json"])["events"]
    sources = {
        "apache_combined.log": parse_clf_logs(
            generated["apache_combined.log"], "apache_combined.log", project_id="PRJ-test",
            asset_id="AST-test", timezone_name="UTC"
        ).events,
        "auth.log": parse_auth_log(
            generated["auth.log"], "auth.log", project_id="PRJ-test", asset_id="AST-test",
            year=2026, timezone_name="UTC"
        ).events,
        "firewall.csv": parse_tabular_logs(
            generated["firewall.csv"], "firewall.csv", project_id="PRJ-test", asset_id="AST-test",
            format="csv",
            mapping={"ts": "ts", "src_ip": "src", "dest_ip": "dest_ip",
                     "dest_port": "dest_port"},
            timezone_name="UTC",
        ).events,
    }
    for source, events in sources.items():
        source_labels = sorted(
            [item for item in label_items if item["source"] == source],
            key=lambda item: item["line_number"],
        )
        assert len(events) == len(source_labels)
        for event, label in zip(events, source_labels, strict=True):
            assert str(event.src_ip) == label["src_ip"]
            if source == "firewall.csv":
                assert event.dest_port == label["dest_port"]
            if source == "apache_combined.log":
                assert event.uri == label["uri"].split("?", maxsplit=1)[0]


def test_demo_loader_creates_records_through_crud_and_normal_pentest_parsers():
    projects = InMemoryRepository(Project)
    assets = InMemoryRepository(Asset)
    audit = InMemoryRepository(AuditLog)
    findings = InMemoryRepository(Finding)
    evidence = InMemoryRepository(Evidence)
    history = InMemoryRepository(ImportHistory)
    mappings = InMemoryRepository(ImportFieldMapping)
    log_mappings = InMemoryRepository(LogFieldMapping)
    event_repo = InMemoryRepository(SecurityEvent)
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
    soc_logs = SocLogService(
        projects=projects,
        assets=assets,
        field_mappings=log_mappings,
        event_store=EventStore(event_repo),
    )
    loaded = DemoDatasetService(project_service, asset_service, pentest_service, soc_logs).load(
        seed=21
    )
    assert loaded.project.description.startswith("Clearly labeled synthetic")
    assert [str(address) for address in loaded.asset.tester_ips] == ["10.99.0.5"]
    assert {finding.source for finding in findings.list()} == {"nmap", "zap"}
    assert len(history.list()) == 2
    assert len(evidence.list()) >= 2
    assert loaded.finding_count == 2
    assert loaded.event_count >= 3_700
    assert len(event_repo.list()) == loaded.event_count
    assert any(event.dest_port is not None for event in event_repo.list())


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
