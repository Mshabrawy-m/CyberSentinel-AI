"""Rule schema and safe YAML loading tests."""

from pathlib import Path

import pytest
from pydantic import ValidationError

from modules.detection.loader import load_rules
from modules.detection.schema import DetectionRule

RULES = Path(__file__).parents[1] / "data" / "rules"


def test_all_twelve_rules_load_in_id_order_and_thresholds_are_yaml_data():
    rules = load_rules(RULES)
    assert [rule.id for rule in rules] == [f"R{number:03d}" for number in range(1, 13)]
    assert rules[0].detection.threshold.count == 5
    assert rules[0].detection.threshold.window == "2m"
    assert rules[0].detection.severity_escalations[0].count == 20


@pytest.mark.parametrize(
    "change",
    [
        {"unexpected": "field"},
        {"detection": {"fields": ["uri"], "regex_any": ["("]}},
        {"detection": {"fields": ["uri"], "regex_any": ["(a+)+$"]}},
        {"detection": {"fields": ["not_a_column"]}},
    ],
)
def test_schema_rejects_unknown_fields_invalid_regex_and_unsupported_columns(change):
    payload = {
        "id": "R099",
        "name": "Bad rule",
        "version": 1,
        "logsource": "webserver",
        "detection": {"fields": ["uri"], "threshold": {
            "count": 1, "window": "1m", "group_by": ["src_ip"],
            "severity_if_met": "medium",
        }},
        "severity": "medium",
        **change,
    }
    with pytest.raises(ValidationError):
        DetectionRule.model_validate(payload)


def test_yaml_loader_rejects_duplicate_ids(tmp_path):
    content = (RULES / "R001.yaml").read_text(encoding="utf-8")
    (tmp_path / "a.yaml").write_text(content, encoding="utf-8")
    (tmp_path / "b.yaml").write_text(content, encoding="utf-8")
    with pytest.raises(ValueError, match="Duplicate detection rule ID"):
        load_rules(tmp_path)
