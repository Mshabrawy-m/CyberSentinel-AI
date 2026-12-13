"""CVE extraction is offline, normalized, deduplicated, and bounded."""

from modules.vulnerability.cve import extract_cves


def test_extract_cves_normalizes_deduplicates_and_scans_multiple_text_fields():
    values = extract_cves(
        "cve-2024-1234 appears twice: CVE-2024-1234",
        "Evidence says cVe-2025-98765.",
    )
    assert values == ["CVE-2024-1234", "CVE-2025-98765"]


def test_extract_cves_caps_results_per_finding():
    identifiers = " ".join(f"CVE-2024-{index:04d}" for index in range(60))
    assert len(extract_cves(identifiers)) == 50
