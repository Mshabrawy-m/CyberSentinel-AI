"""Safe loader for strict YAML detection rules."""

from pathlib import Path
from typing import Any

import yaml

from modules.detection.schema import DetectionRule


def load_rules(directory: Path | str) -> list[DetectionRule]:
    """Load and validate all YAML rules in a directory in stable ID order."""
    root = Path(directory)
    rules: list[DetectionRule] = []
    seen_ids: set[str] = set()
    for path in sorted(root.glob("*.yaml")):
        try:
            payload: Any = yaml.safe_load(path.read_text(encoding="utf-8"))
        except (OSError, yaml.YAMLError) as exc:
            raise ValueError(f"Could not load detection rule {path.name}: {exc}") from exc
        if not isinstance(payload, dict):
            raise ValueError(f"Detection rule {path.name} must contain one YAML mapping.")
        rule = DetectionRule.model_validate(payload)
        if rule.id in seen_ids:
            raise ValueError(f"Duplicate detection rule ID: {rule.id}.")
        seen_ids.add(rule.id)
        rules.append(rule)
    return rules
