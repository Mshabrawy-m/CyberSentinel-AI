"""Compact Enterprise ATT&CK subset schema and size checks."""

import json
from pathlib import Path

SUBSET_PATH = Path(__file__).parents[1] / "data" / "mitre" / "attack_subset.json"


def test_attack_subset_has_bounded_technique_and_tactic_records():
    raw = SUBSET_PATH.read_bytes()
    payload = json.loads(raw)
    assert len(raw) < 1_000_000
    assert payload["attack_version"]
    assert payload["source_url"].startswith("https://raw.githubusercontent.com/mitre-attack/")
    assert payload["techniques"]
    assert payload["tactics"]
    tactic_ids = {tactic["id"] for tactic in payload["tactics"]}
    assert all(
        {"id", "name", "tactics", "description", "url"} <= technique.keys()
        and len(technique["description"]) <= 300
        and set(technique["tactics"]) <= tactic_ids
        for technique in payload["techniques"]
    )
    assert all(
        {"id", "name", "description", "url"} <= tactic.keys()
        and len(tactic["description"]) <= 300
        for tactic in payload["tactics"]
    )
