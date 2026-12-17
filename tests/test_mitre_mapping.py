"""Cached ATT&CK loading and rule-reference validation tests."""

import tracemalloc
from pathlib import Path

import pytest

from modules.detection.loader import load_rules
from modules.mitre.service import (
    MitreMappingService,
    load_mitre_service,
    read_attack_subset,
    read_vulnerability_classes,
)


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
