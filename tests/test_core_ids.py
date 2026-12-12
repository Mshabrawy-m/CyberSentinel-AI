"""Tests for stable IDs and Addendum §5 dedup keys."""

import hashlib

from core.ids import content_hash, event_dedup_key, finding_dedup_key, stable_id


def test_stable_id_is_deterministic_for_canonical_content() -> None:
    assert stable_id("FND", {"name": "finding", "asset": "asset-1"}) == stable_id(
        "FND", {"asset": "asset-1", "name": "finding"}
    )


def test_content_hash_handles_raw_bytes() -> None:
    assert content_hash(b"evidence") == hashlib.sha256(b"evidence").hexdigest()


def test_finding_dedup_key_uses_addendum_component_order() -> None:
    parts = ("zap", "asset-1", "CWE-79", "/search", "GET", "q")
    expected = hashlib.sha256("|".join(parts).encode("utf-8")).hexdigest()
    assert finding_dedup_key(*parts) == expected


def test_event_dedup_key_is_deterministic_for_utc_timestamp() -> None:
    args = ("2026-12-12T10:00:00+00:00", "192.0.2.4", "GET", "/", 200, "a" * 64)
    expected = hashlib.sha256("|".join(str(part) for part in args).encode("utf-8")).hexdigest()
    assert event_dedup_key(*args) == expected
