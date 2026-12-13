"""CVSS v3.1 reference cases and strict vector validation."""

import pytest

from modules.vulnerability.cvss import (
    calculate_base_score,
    parse_vector,
    score_vector,
    severity_band,
)


@pytest.mark.parametrize(
    ("vector", "expected"),
    [
        ("AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8),
        ("AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", 10.0),
        ("AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", 6.1),
        ("AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N", 5.5),
        ("AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H", 8.8),
        ("AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N", 0.0),
    ],
)
def test_first_v31_base_score_vectors(vector: str, expected: float):
    assert calculate_base_score(vector) == expected


@pytest.mark.parametrize(
    "vector",
    [
        "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H",  # missing A
        "AV:X/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",  # invalid value
        "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/AV:N",  # duplicate
        "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/BOGUS:X",  # unknown metric
        "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/PR:H",  # invalid PR for scope
    ],
)
def test_malformed_or_invalid_v31_vectors_rejected(vector: str):
    with pytest.raises(ValueError):
        parse_vector(vector)


def test_v40_is_preserved_but_never_recomputed():
    vector = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"
    parsed = score_vector(vector)
    assert parsed.vector == vector
    assert parsed.version == "4.0"
    assert parsed.score is None
    assert parsed.severity is None
    with pytest.raises(ValueError, match="display-only"):
        calculate_base_score(vector)


@pytest.mark.parametrize(
    ("score", "band"),
    [
        (0, "None"),
        (0.1, "Low"),
        (3.9, "Low"),
        (4, "Medium"),
        (6.9, "Medium"),
        (7, "High"),
        (8.9, "High"),
        (9, "Critical"),
        (10, "Critical"),
    ],
)
def test_severity_bands(score: float, band: str):
    assert severity_band(score) == band
