"""Compact Enterprise ATT&CK subset schema and size checks."""

import json
from pathlib import Path

import pytest

from tools import build_mitre_subset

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


def test_source_download_rejects_non_https_url(monkeypatch):
    def unexpected_request(*args, **kwargs):
        raise AssertionError("A non-HTTPS source must not be opened.")

    monkeypatch.setattr(build_mitre_subset, "SOURCE_URL", "file:///untrusted.json")
    monkeypatch.setattr(build_mitre_subset, "urlopen", unexpected_request)
    with pytest.raises(ValueError, match="must use HTTPS"):
        build_mitre_subset._read_source(None)
