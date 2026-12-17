"""Cached ATT&CK loading and rule-reference validation tests."""

import tracemalloc
from pathlib import Path

import pytest

from modules.detection import DetectionEngine
from modules.detection.loader import load_rules
from modules.mitre.service import (
    MitreMappingService,
    load_mitre_service,
    read_attack_subset,
    read_vulnerability_classes,
)
from modules.pentest.parsers import parse_zap_json
from tools.evaluate_detection import _parsed_events
from tools.gen_demo_data import build_demo_files


def test_cached_service_resolves_every_loaded_rule_and_class_reference():
    service = load_mitre_service()
    assert service.rules
    assert service.techniques
    rule_techniques = {technique for rule in service.rules for technique in rule.attack}
    class_techniques = {item.attack_id for item in service.vulnerability_classes}
    assert rule_techniques <= service.techniques.keys()
    assert class_techniques <= service.techniques.keys()


def test_mapping_fails_loudly_when_a_loaded_rule_technique_is_missing():
    subset = read_attack_subset()
    rules = load_rules("data/rules")
    target_rule = next(rule for rule in rules if rule.attack)
    missing_id = target_rule.attack[0]
    shortened = subset.model_copy(
        update={"techniques": [item for item in subset.techniques if item.id != missing_id]}
    )
    with pytest.raises(ValueError, match=missing_id):
        MitreMappingService(shortened, rules, [])


def test_class_table_id_resolves_and_runtime_load_peak_stays_below_8_mib():
    subset_path = Path("data/mitre/attack_subset.json")
    classes = read_vulnerability_classes()
    assert classes
    technique_ids = {technique.id for technique in read_attack_subset().techniques}
    assert all(item.attack_id in technique_ids for item in classes)
    tracemalloc.start()
    read_attack_subset(subset_path)
    _current, peak = tracemalloc.get_traced_memory()
    tracemalloc.stop()
    assert peak < 8 * 1024 * 1024


def test_demo_findings_and_alerts_produce_measured_coverage_counts():
    service = load_mitre_service()
    files = build_demo_files()
    findings = parse_zap_json(files["zap_demo.json"], "zap_demo.json", "AST-demo").findings
    frame, _metadata, ioc_ips = _parsed_events()
    alerts = DetectionEngine().run(
        frame,
        load_rules("data/rules"),
        ioc_ips=ioc_ips,
        timezone_name="UTC",
    ).alerts
    matrix = service.coverage_matrix(findings, alerts)
    assert (matrix.total, matrix.covered, matrix.not_covered, matrix.not_applicable) == (
        706, 7, 0, 699
    )
    sql_technique_id = service.vulnerability_classes[0].attack_id
    sql_row = next(row for row in matrix.rows if row.technique.id == sql_technique_id)
    assert sql_row.status == "covered"
    assert sql_row.finding_ids
    assert sql_row.alert_ids


def test_technique_search_matches_id_name_and_tactic_substrings():
    service = load_mitre_service()
    technique = service.subset.techniques[0]
    tactic = service.tactics[technique.tactics[0]]

    assert technique in service.search(technique.id.lower())
    assert technique in service.search(technique.name[:5].lower())
    assert technique in service.search(tactic.name[:5].lower())
    assert service.search("no matching technique or tactic") == ()


def test_mitre_page_search_and_detail_render_with_demo_evidence():
    from streamlit.testing.v1 import AppTest

    app = AppTest.from_file("../app.py").run(timeout=10)
    app.switch_page("ui/pages/projects.py").run(timeout=10)
    next(button for button in app.button if button.label == "Load demo dataset").click().run(
        timeout=10
    )
    app.switch_page("ui/pages/detections.py").run(timeout=10)
    next(button for button in app.button if button.label == "Run detection").click().run(
        timeout=10
    )
    app.switch_page("ui/pages/mitre.py").run(timeout=10)
    assert not app.exception, [exception.message for exception in app.exception]
    assert any(
        item.value == "Coverage reflects imported rules and sources only."
        for item in app.caption
    )

    service = load_mitre_service()
    target_id = service.vulnerability_classes[0].attack_id
    app.text_input(key="mitre-search").set_value(target_id).run(timeout=10)
    assert not app.exception, [exception.message for exception in app.exception]
    assert any(
        option.startswith(f"{target_id} ·")
        for option in app.selectbox(key="mitre-technique-detail").options
    )
    assert any(item.value.startswith("Finding ") for item in app.caption)
    assert any(item.value.startswith("Alert ") for item in app.caption)
